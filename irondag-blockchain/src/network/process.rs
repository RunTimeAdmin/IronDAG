//! Serving sync requests, handling peer messages, orphans and block relay.

use super::*;

/// Longest one sync request may take to serve. The asking node waits half this for
/// each of the reply's two parts (`SYNC_TIMEOUT_SECS`). Without a limit, a peer that
/// stops reading would hold the reply in memory for good.
pub(super) const SYNC_SERVE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(2 * sync::SYNC_TIMEOUT_SECS);

/// Block replies one connection may have in flight. An honest node asks a peer for one
/// page at a time.
pub(super) const SYNC_REPLIES_PER_PEER: usize = 2;

/// Block replies this node holds at once over all peers. A reply is up to
/// `MAX_SYNC_RESPONSE_SIZE` and a peer that stops reading keeps it until
/// `SYNC_SERVE_TIMEOUT`, so this caps that memory at about 160 MB.
pub(super) const SYNC_REPLIES_TOTAL: usize = 32;

/// A slot to build and send one block reply. None if the connection already has
/// `SYNC_REPLIES_PER_PEER` in flight; otherwise waits for one of the node's
/// `SYNC_REPLIES_TOTAL`.
pub(super) async fn sync_reply_slot<'a>(
    connection_slots: &'a tokio::sync::Semaphore,
    node_slots: &'a tokio::sync::Semaphore,
) -> Option<(
    tokio::sync::SemaphorePermit<'a>,
    tokio::sync::SemaphorePermit<'a>,
)> {
    let connection = connection_slots.try_acquire().ok()?;
    let node = node_slots.acquire().await.ok()?;
    Some((connection, node))
}

/// Handle a sync protocol stream
pub(super) async fn handle_sync_stream(
    send_stream: &mut quinn::SendStream,
    recv_stream: &mut quinn::RecvStream,
    peer_addr: SocketAddr,
    blockchain: Arc<RwLock<Blockchain>>,
    // The connection's and the node's block reply slots (`sync_reply_slot`).
    connection_slots: &tokio::sync::Semaphore,
    node_slots: &tokio::sync::Semaphore,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use crate::network::sync::{
        MAX_BLOCKS_PER_REQUEST, SYNC_MAGIC, SYNC_TIMEOUT_SECS, SYNC_VERSION,
    };
    use std::time::Duration;

    // Read magic + version + request type
    let mut header = [0u8; 10];
    tokio::time::timeout(
        Duration::from_secs(SYNC_TIMEOUT_SECS),
        recv_stream.read_exact(&mut header),
    )
    .await??;

    // Verify magic
    if &header[0..8] != SYNC_MAGIC {
        warn!("Invalid magic from {} - possible attack", peer_addr);
        return Ok(());
    }

    let version = header[8];
    let request_type = header[9];

    // Only the current protocol: tip and locator requests (D3b-5).
    if version != SYNC_VERSION {
        warn!("Unsupported sync version {} from {}", version, peer_addr);
        return Ok(());
    }

    match request_type {
        2 => {
            // GetTip (D3b-5): the applied tip and its cumulative work.
            let tip = blockchain.read().await.sync_tip();
            let payload = crate::network::sync::encode_tip(tip);
            send_stream
                .write_all(&(payload.len() as u32).to_le_bytes())
                .await?;
            send_stream.write_all(&payload).await?;
            send_stream.flush().await?;
        }
        3 | 4 => {
            // GetBlocksAfter (D3b-5): the applied order after the newest block both
            // selected chains share, found from the peer's locator. Type 4 gets each
            // public key once.
            use crate::network::sync::{decode_blocks_after, KeysOncePage, MAX_LOCATOR_HASHES};
            let mut len_bytes = [0u8; 4];
            tokio::time::timeout(
                Duration::from_secs(SYNC_TIMEOUT_SECS),
                recv_stream.read_exact(&mut len_bytes),
            )
            .await??;
            let locator_len = u32::from_le_bytes(len_bytes);
            if locator_len as usize > MAX_LOCATOR_HASHES {
                warn!(
                    "{} sent a locator of {} hashes, refused",
                    peer_addr, locator_len
                );
                return Ok(());
            }
            let mut rest = vec![0u8; 32 * locator_len as usize + 12];
            tokio::time::timeout(
                Duration::from_secs(SYNC_TIMEOUT_SECS),
                recv_stream.read_exact(&mut rest),
            )
            .await??;
            let (locator, offset, max) = match decode_blocks_after(locator_len, &rest) {
                Ok(request) => request,
                Err(e) => {
                    warn!("{} sent a bad GetBlocksAfter request: {}", peer_addr, e);
                    return Ok(());
                }
            };
            let max = (max as u64).min(MAX_BLOCKS_PER_REQUEST) as usize;
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            // Keeps the reply under the client's response limit, with some room spare.
            const BUDGET: usize = crate::network::sync::MAX_SYNC_RESPONSE_SIZE as usize - 64 * 1024;
            let Some(_slots) = sync_reply_slot(connection_slots, node_slots).await else {
                warn!(
                    "{} has {} block requests open already, refused",
                    peer_addr, SYNC_REPLIES_PER_PEER
                );
                return Ok(());
            };
            // Only the encoded reply is kept while the peer reads it.
            let (count, payload) = if request_type == 4 {
                let page = KeysOncePage::build(&*blockchain.read().await, &locator, offset, max);
                (page.len(), bincode::serialize(&page)?)
            } else {
                let blocks = blockchain
                    .read()
                    .await
                    .blocks_after(&locator, offset, max, BUDGET);
                let mut payload = Vec::new();
                payload.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
                bincode::serialize_into(&mut payload, &blocks)?;
                (blocks.len(), payload)
            };
            info!(
                "Sending {} blocks after the fork point (offset {}, {} bytes) to {}",
                count,
                offset,
                payload.len(),
                peer_addr
            );
            send_stream
                .write_all(&(payload.len() as u32).to_le_bytes())
                .await?;
            send_stream.write_all(&payload).await?;
            send_stream.flush().await?;
        }
        _ => {
            warn!(
                "Unknown request type {} from {} - possible attack",
                request_type, peer_addr
            );
        }
    }

    Ok(())
}

/// The blocks of `hashes` this node holds, in that order, up to the first that would
/// take them past `max_bytes`. The peer gets the rest through sync.
pub(super) fn blocks_for_reply(
    chain: &Blockchain,
    hashes: &[Hash],
    max_bytes: usize,
) -> Vec<Block> {
    let mut size = 0;
    hashes
        .iter()
        .filter_map(|hash| chain.get_block_by_hash(hash))
        .take_while(|block| {
            size += block.encoded_size();
            size <= max_bytes
        })
        .collect()
}

/// Process incoming network message with QUIC send stream
pub(super) async fn process_message_with_arc(
    message: NetworkMessage,
    blockchain: &Arc<RwLock<Blockchain>>,
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    send_stream: &Arc<Mutex<quinn::SendStream>>,
    from_addr: SocketAddr,
    // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
    orphan_pool: &Arc<sync::OrphanPool>,
    mining_manager: Option<&Arc<crate::mining::MiningManager>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_connect_tx: Option<&mpsc::Sender<SocketAddr>>,
    listen_addr: SocketAddr,
    max_peers: Option<u32>,
    tx_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    block_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    // Partition detection fields
    partition_detected: &Arc<AtomicBool>,
    partition_start: &Arc<RwLock<Option<Instant>>>,
    last_block_received: &Arc<RwLock<Instant>>,
    local_tip_height: &Arc<AtomicU64>,
    // Peer exchange fields
    peer_advertised_addrs: &Arc<RwLock<HashMap<SocketAddr, String>>>,
    peer_request_peers_time: &Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    // Jaccard Sybil detection
    peer_exchange_lists: &Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    peers_asked: &RwLock<HashSet<SocketAddr>>,
    // Peers to sync from soon (D3b-5)
    sync_wanted: &Arc<Mutex<HashSet<SocketAddr>>>,
    tx_relay: &Arc<tx_relay::TxRelay>,
    block_requests: &Arc<block_requests::BlockRequests>,
    forks: &ForkSchedule,
) -> crate::error::BlockchainResult<()> {
    process_message(
        message,
        blockchain,
        peers,
        send_stream,
        from_addr,
        orphan_pool,
        mining_manager,
        gossip_streams,
        peer_connect_tx,
        listen_addr,
        max_peers,
        tx_seen,
        block_seen,
        peer_scores,
        partition_detected,
        partition_start,
        last_block_received,
        local_tip_height,
        peer_advertised_addrs,
        peer_request_peers_time,
        peer_exchange_lists,
        peers_asked,
        sync_wanted,
        tx_relay,
        block_requests,
        forks,
    )
    .await
}

/// Record that this node is sending `peer` a `RequestPeers`, so its one `Peers`
/// answer is read. Called before the request goes out, so an answer cannot
/// arrive first. Peers no longer connected are dropped from the set here.
pub(super) async fn note_peers_asked(
    peers_asked: &RwLock<HashSet<SocketAddr>>,
    peers: &RwLock<HashSet<SocketAddr>>,
    peer: SocketAddr,
) {
    let connected = peers.read().await;
    let mut asked = peers_asked.write().await;
    asked.retain(|a| connected.contains(a));
    asked.insert(peer);
}

/// Store a checked block whose parents are missing in the orphan pool. Orphans it
/// pushes out are forgotten as seen, so a relay of one is not dropped as a
/// duplicate. A block outside the window around the local `tip` is not stored
/// (N-5). Returns the block's parents, to request from the sender, or nothing if
/// it was not stored.
pub(super) async fn store_orphan(
    orphan_pool: &sync::OrphanPool,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    block: CheckedBlock,
    from_addr: SocketAddr,
    tip: u64,
) -> Vec<Hash> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if !sync::orphan_in_window(block.block(), tip, now) {
        debug!(
            "Orphan #{} from {} is outside the window around tip {}; not stored",
            block.block().header.block_number,
            from_addr,
            tip
        );
        return Vec::new();
    }
    let added = orphan_pool.add_orphan(block, from_addr).await;
    if !added.parents.is_empty() {
        crate::metrics::PEER_BLOCK_COUNTERS.orphan_stored(added.evicted.len());
    }
    if !added.evicted.is_empty() {
        let mut seen = block_seen.write().await;
        for hash in &added.evicted {
            seen.remove(hash);
        }
    }
    added.parents
}

/// Add every orphan whose parents are all in the chain, again while that makes
/// more ready (N-2). Orphans still missing a parent stay in the pool. The chain is
/// taken once per orphan, not for the whole pass. An orphan the chain refuses has
/// its hash forgotten as seen, so the genuine block with that hash is still
/// accepted (N-6), and its sender is penalized. Returns how many were added.
pub(super) async fn resolve_orphans(
    blockchain: &RwLock<Blockchain>,
    orphan_pool: &sync::OrphanPool,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) -> usize {
    let mut added = 0;
    loop {
        let ready = {
            let bc = blockchain.read().await;
            orphan_pool
                .take_ready(|hash| bc.has_block_hash(hash) || bc.get_block_by_hash(hash).is_some())
                .await
        };
        if ready.is_empty() {
            return added;
        }
        for (orphan, peer) in ready {
            let hash = orphan.block().hash;
            let number = orphan.block().header.block_number;
            let result = blockchain.write().await.add_checked_block(orphan).await;
            match result {
                Ok(true) => added += 1,
                Ok(false) => {}
                Err(crate::error::BlockchainError::ReorgRefused(reason)) => {
                    warn!("Orphan #{} from {} refused: {}", number, peer, reason);
                }
                Err(e) => {
                    warn!("Orphan #{} from {} refused: {}", number, peer, e);
                    block_seen.write().await.remove(&hash);
                    penalize_peer(
                        &mut *peer_scores.write().await,
                        &peer,
                        PenaltyReason::InvalidBlock,
                    );
                }
            }
            tokio::task::yield_now().await;
        }
    }
}

/// Check a block from a peer before it takes the chain lock or enters the orphan
/// pool (H-1, H-2). `Blockchain::check_block` runs on a blocking thread, so an
/// invalid block never holds the chain. A Stream B block first spends one unit of
/// the peer's verification budget, then needs a free Stream B pool permit, so all
/// peers together queue at most one hash per pool worker. Returns None if the
/// block is refused: over budget or no permit free (dropped without penalty), or
/// invalid (penalized; a bad proof of work bans, and a block made under other rules
/// marks the peer `wrong_rules` instead). Either way its declared hash is forgotten, so the genuine block with that
/// hash is still accepted later (L-4).
pub(super) async fn check_peer_block(
    block: &Block,
    forks: &ForkSchedule,
    from_addr: SocketAddr,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) -> Option<CheckedBlock> {
    let mut permit = None;
    if block.header.stream_type == crate::types::StreamType::StreamB {
        let within_budget = peer_scores
            .write()
            .await
            .spend_verify_budget(&from_addr, Instant::now());
        if !within_budget {
            debug!(
                "Dropping Stream B block #{} from {}: verification budget spent",
                block.header.block_number, from_addr
            );
            crate::metrics::PEER_BLOCK_COUNTERS
                .refused(crate::metrics::BlockRefusal::StreamBUnchecked);
            block_seen.write().await.remove(&block.hash);
            return None;
        }
        permit = crate::pow::stream_b_pool().try_permit();
        if permit.is_none() {
            debug!(
                "Dropping Stream B block #{} from {}: Stream B pool is full",
                block.header.block_number, from_addr
            );
            crate::metrics::PEER_BLOCK_COUNTERS
                .refused(crate::metrics::BlockRefusal::StreamBUnchecked);
            block_seen.write().await.remove(&block.hash);
            return None;
        }
    }
    let candidate = block.clone();
    let forks = *forks;
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Blockchain::check_block(candidate, &forks)
    })
    .await
    .unwrap_or(Err(crate::error::BlockValidationError::UnsupportedStream));
    match checked {
        Ok(checked) => Some(checked),
        Err(e) => {
            refuse_peer_block(
                &e,
                &block.header,
                &block.hash,
                from_addr,
                block_seen,
                peer_scores,
            )
            .await;
            None
        }
    }
}

/// A peer block failed a check that needs no parents: count it, forget its declared
/// hash, and penalize the sender (or mark it `wrong_rules`, see `is_wrong_rules`).
async fn refuse_peer_block(
    e: &crate::error::BlockValidationError,
    header: &crate::blockchain::BlockHeader,
    hash: &Hash,
    from_addr: SocketAddr,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) {
    warn!(
        "Block #{} from {} refused: {}",
        header.block_number, from_addr, e
    );
    crate::metrics::PEER_BLOCK_COUNTERS.refused(crate::metrics::BlockRefusal::from_validation(
        e,
        header.stream_type,
    ));
    block_seen.write().await.remove(hash);
    let mut scores = peer_scores.write().await;
    if is_wrong_rules(e) {
        scores.entry(from_addr).or_default().wrong_rules = true;
    } else {
        penalize_peer(&mut scores, &from_addr, block_penalty(e));
    }
}

/// `check_peer_block` for a gossiped block, counting it as novel for its sender
/// only when it passes. A block refused or dropped unchecked has its hash
/// forgotten, so counting it first would credit the same block on every resend.
pub(super) async fn check_gossip_block(
    block: &Block,
    forks: &ForkSchedule,
    from_addr: SocketAddr,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) -> Option<CheckedBlock> {
    let checked = check_peer_block(block, forks, from_addr, block_seen, peer_scores).await?;
    if let Some(score) = peer_scores.write().await.get_mut(&from_addr) {
        score.novel_blocks = score.novel_blocks.saturating_add(1);
    }
    Some(checked)
}

pub(super) async fn process_message(
    message: NetworkMessage,
    blockchain: &Arc<RwLock<Blockchain>>,
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    send_stream: &Arc<Mutex<quinn::SendStream>>,
    from_addr: SocketAddr,
    // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
    orphan_pool: &Arc<sync::OrphanPool>,
    mining_manager: Option<&Arc<crate::mining::MiningManager>>,
    _gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_connect_tx: Option<&mpsc::Sender<SocketAddr>>,
    listen_addr: SocketAddr,
    max_peers: Option<u32>,
    tx_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    block_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    // Partition detection fields
    partition_detected: &Arc<AtomicBool>,
    partition_start: &Arc<RwLock<Option<Instant>>>,
    last_block_received: &Arc<RwLock<Instant>>,
    local_tip_height: &Arc<AtomicU64>,
    // Peer exchange fields
    peer_advertised_addrs: &Arc<RwLock<HashMap<SocketAddr, String>>>,
    peer_request_peers_time: &Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    // Jaccard Sybil detection
    peer_exchange_lists: &Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    peers_asked: &RwLock<HashSet<SocketAddr>>,
    // Peers to sync from soon (D3b-5)
    sync_wanted: &Arc<Mutex<HashSet<SocketAddr>>>,
    tx_relay: &Arc<tx_relay::TxRelay>,
    block_requests: &Arc<block_requests::BlockRequests>,
    forks: &ForkSchedule,
) -> crate::error::BlockchainResult<()> {
    match message {
        NetworkMessage::Handshake {
            listen_addr: peer_listen_addr,
            capabilities: peer_caps,
        } => {
            debug!(
                "Received handshake from {}, listen address: {}, capabilities: {:#010x}",
                from_addr, peer_listen_addr, peer_caps
            );
            // Keep peer keyed by actual remote address (from_addr) only. Do NOT insert
            // listen_sock_addr into peers or remap the connection: multiple sync nodes
            // often advertise the same address (e.g. 127.0.0.1:8080), which would collapse
            // to one entry and cause "only syncs to one device". Keying by from_addr
            // gives one entry per TCP connection so broadcast and sync work for all peers.
            if peer_listen_addr.parse::<SocketAddr>().is_err() {
                warn!("Invalid listen address in handshake: {}", peer_listen_addr);
            } else {
                // Store the advertised address for peer exchange
                peer_advertised_addrs
                    .write()
                    .await
                    .insert(from_addr, peer_listen_addr);
            }
            // Peer already in peers (inserted on accept). Connection already stored under from_addr.
        }
        NetworkMessage::NewBlock { block } => {
            // Check if we've already seen this block (deduplication). A block seen
            // before counts as a duplicate for the sender; a new one counts as novel
            // only once it passes `check_gossip_block` below.
            let seen_before = {
                let mut block_seen = block_seen.write().await;
                let seen_before = block_seen.contains_key(&block.hash);
                if !seen_before {
                    // Mark as seen before processing (atomic insert + cleanup)
                    block_seen.insert(block.hash, Instant::now());
                    // Evict old entries if cache is full
                    evict_seen_cache(&mut block_seen, 10_000);
                }
                seen_before
            };
            if seen_before {
                if let Some(score) = peer_scores.write().await.get_mut(&from_addr) {
                    score.duplicate_blocks = score.duplicate_blocks.saturating_add(1);
                }
                debug!(
                    "[DEDUP] Block 0x{} already seen, skipping",
                    hex::encode(&block.hash.0[..8])
                );
                return Ok(());
            }

            // Partition detection: Check peer divergence (peer ahead of us)
            let local_height = local_tip_height.load(Ordering::Relaxed);
            let peer_height = block.header.block_number;
            if peer_height > local_height + PARTITION_PEER_DIVERGENCE_BLOCKS {
                let diff = peer_height.saturating_sub(local_height);
                warn!(
                    "[PARTITION] Peer {} is {} blocks ahead (local: {}, peer: {}) - syncing",
                    from_addr, diff, local_height, peer_height
                );
            }

            // Calculate freshness (delta from local tip)
            let height_delta = if local_height > peer_height {
                local_height - peer_height
            } else {
                0
            };

            // Checked off the chain lock (H-2): an invalid block never takes it.
            let Some(checked) =
                check_gossip_block(&block, forks, from_addr, block_seen, peer_scores).await
            else {
                return Ok(());
            };

            let mut bc = blockchain.write().await;

            // Check if block is orphan (missing parents)
            let mut is_orphan = false;
            let mut _missing_parent: Option<crate::types::Hash> = None;
            for parent_hash in &block.header.parent_hashes {
                if bc.get_block_by_hash(parent_hash).is_none() {
                    is_orphan = true;
                    _missing_parent = Some(*parent_hash);
                    break;
                }
            }

            if is_orphan {
                // Not while holding the chain: the reply below waits on the
                // peer's flow control, and a stalled peer would stall this node.
                let tip = bc.latest_block_number();
                drop(bc);
                let missing_parents =
                    store_orphan(orphan_pool, block_seen, checked, from_addr, tip).await;
                if !missing_parents.is_empty() {
                    let request = NetworkMessage::RequestMissingParents {
                        hashes: missing_parents,
                    };
                    let data = bincode::serialize(&timestamped(request))?;
                    let _ = write_framed(&mut *send_stream.lock().await, &data).await;
                }
                // The direct parents may not be enough: the sender is on a branch
                // this node lacks. Sync from it (D3b-5).
                sync_wanted.lock().await.insert(from_addr);
            } else {
                match bc.add_checked_block(checked).await {
                    Ok(true) => {
                        // Update local tip height
                        local_tip_height.fetch_max(block.header.block_number, Ordering::Relaxed);

                        // Partition recovery: Check if we were in a partition
                        let was_partitioned = partition_detected.swap(false, Ordering::Relaxed);
                        if was_partitioned {
                            let partition_start_time = *partition_start.read().await;
                            if let Some(start) = partition_start_time {
                                let duration_secs = start.elapsed().as_secs();
                                warn!("[PARTITION] Recovery detected after {}s partition - resuming normal operation", duration_secs);
                            }
                            *partition_start.write().await = None;
                        }

                        // Update last_block_received timestamp
                        *last_block_received.write().await = Instant::now();

                        // Track valid block delivered from this peer with freshness scoring
                        {
                            let mut scores = peer_scores.write().await;
                            if let Some(score) = scores.get_mut(&from_addr) {
                                score.blocks_delivered += 1;
                                score.last_block_height_delta = height_delta as i64;

                                // Freshness scoring: compare block height to local tip
                                if height_delta > STALE_BLOCK_THRESHOLD {
                                    score.stale_blocks = score.stale_blocks.saturating_add(1);

                                    // Check if stale ratio exceeds 50% and warn
                                    let total_blocks =
                                        score.stale_blocks.saturating_add(score.fresh_blocks);
                                    if total_blocks >= FRESHNESS_MIN_SAMPLE_SIZE {
                                        let stale_pct = (score.stale_blocks as f64
                                            / total_blocks as f64)
                                            * 100.0;
                                        if stale_pct > 50.0 {
                                            warn!("Peer {} has {:.0}% stale blocks ({}/{}), possible eclipse or dead fork",
                                                  from_addr, stale_pct, score.stale_blocks, total_blocks);
                                        }
                                    }
                                } else {
                                    score.fresh_blocks = score.fresh_blocks.saturating_add(1);
                                }
                            }
                        }

                        // Relay block to random subset of peers (fanout)
                        // Don't relay to the peer we received it from
                        drop(bc); // Release blockchain lock before relay
                        relay_block_to_peers(
                            &block,
                            from_addr,
                            peers,
                            _gossip_streams,
                            block_seen,
                            mining_manager,
                        )
                        .await;

                        // Then the orphans this block unblocks.
                        resolve_orphans(blockchain, orphan_pool, block_seen, peer_scores).await;
                    }
                    Ok(false) => { /* duplicate, already had block */ }
                    Err(crate::error::BlockchainError::ReorgRefused(reason)) => {
                        // A valid block on a branch forked deeper than this node will
                        // switch. An honest peer on the other side sends these: no
                        // penalty (D3b-5).
                        warn!(
                            "Block #{} from {} refused: {}",
                            block.header.block_number, from_addr, reason
                        );
                    }
                    Err(e) => {
                        error!("Failed to add block #{}: {}", block.header.block_number, e);
                        // The seen-set is keyed on a hash the block itself declared. Forget it
                        // so a mangled copy cannot make us drop the genuine block.
                        block_seen.write().await.remove(&block.hash);
                        // Penalize peer for sending invalid block
                        let mut scores = peer_scores.write().await;
                        penalize_peer(&mut scores, &from_addr, PenaltyReason::InvalidBlock);
                    }
                }
            }
        }
        NetworkMessage::NewCompactBlock { compact_block } => {
            // No block holds more transactions than this; checked before the block
            // is marked seen, so a padded copy cannot shadow the real one.
            let tx_count = compact_block.short_ids.len() + compact_block.prefilled_txs.len();
            if tx_count > sync::MAX_BLOCK_TXS {
                warn!(
                    "Ignoring compact block from {} with {} transactions (max {})",
                    from_addr,
                    tx_count,
                    sync::MAX_BLOCK_TXS
                );
                return Ok(());
            }

            // Calculate the block hash from the header
            // The declared proof-of-work hash, as for a full block. The check after
            // rebuilding recomputes it and refuses the block if it differs.
            let block_hash = compact_block.block_hash();

            // Check if we've already seen this block (deduplication)
            {
                let mut block_seen = block_seen.write().await;
                if block_seen.contains_key(&block_hash) {
                    debug!(
                        "[DEDUP] Compact block 0x{} already seen, skipping",
                        hex::encode(&block_hash.0[..8])
                    );
                    return Ok(());
                }
                // Mark as seen before processing (atomic insert + cleanup)
                block_seen.insert(block_hash, Instant::now());
                // Evict old entries if cache is full
                evict_seen_cache(&mut block_seen, 10_000);
            }

            // Partition detection: Check peer divergence (peer ahead of us)
            let local_height = local_tip_height.load(Ordering::Relaxed);
            let peer_height = compact_block.header.block_number;
            if peer_height > local_height + PARTITION_PEER_DIVERGENCE_BLOCKS {
                let diff = peer_height.saturating_sub(local_height);
                warn!(
                    "[PARTITION] Peer {} is {} blocks ahead (local: {}, peer: {}) - syncing",
                    from_addr, diff, local_height, peer_height
                );
            }

            // The header first: a compact block that fails the checks needing only its
            // header is refused before its transactions are looked up in the pool.
            if let Err(e) = Blockchain::precheck_header(&compact_block.header, &block_hash, forks) {
                refuse_peer_block(
                    &e,
                    &compact_block.header,
                    &block_hash,
                    from_addr,
                    block_seen,
                    peer_scores,
                )
                .await;
                return Ok(());
            }

            let mut rebuilt = false;
            let mut reconstructed_block: Option<Block> = None;

            if let Some(mining_mgr) = mining_manager {
                // Try to reconstruct the block with the pooled transactions it names
                let known = mining_mgr
                    .transactions_by_short_id(&compact_block.short_ids, compact_block.nonce)
                    .await;
                if let Some(block) = compact_block.to_block(known) {
                    rebuilt = true;
                    // Checked off the chain lock, as for a full block (H-2).
                    let Some(checked) =
                        check_peer_block(&block, forks, from_addr, block_seen, peer_scores).await
                    else {
                        return Ok(());
                    };

                    let mut bc = blockchain.write().await;

                    // Check if block is orphan (missing parents)
                    let mut is_orphan = false;
                    for parent_hash in &block.header.parent_hashes {
                        if bc.get_block_by_hash(parent_hash).is_none() {
                            is_orphan = true;
                            break;
                        }
                    }

                    if is_orphan {
                        // Not while holding the chain (see the full-block case).
                        let tip = bc.latest_block_number();
                        drop(bc);
                        let missing_parents =
                            store_orphan(orphan_pool, block_seen, checked, from_addr, tip).await;
                        if !missing_parents.is_empty() {
                            let request = NetworkMessage::RequestMissingParents {
                                hashes: missing_parents,
                            };
                            let data = bincode::serialize(&timestamped(request))?;
                            let _ = write_framed(&mut *send_stream.lock().await, &data).await;
                        }
                        // As for a full block: sync from the sender (D3b-5).
                        sync_wanted.lock().await.insert(from_addr);
                    } else {
                        match bc.add_checked_block(checked).await {
                            Ok(true) => {
                                reconstructed_block = Some(block.clone());

                                // Update local tip height
                                local_tip_height
                                    .fetch_max(block.header.block_number, Ordering::Relaxed);

                                // Partition recovery: Check if we were in a partition
                                let was_partitioned =
                                    partition_detected.swap(false, Ordering::Relaxed);
                                if was_partitioned {
                                    let partition_start_time = *partition_start.read().await;
                                    if let Some(start) = partition_start_time {
                                        let duration_secs = start.elapsed().as_secs();
                                        warn!("[PARTITION] Recovery detected after {}s partition - resuming normal operation", duration_secs);
                                    }
                                    *partition_start.write().await = None;
                                }

                                // Update last_block_received timestamp
                                *last_block_received.write().await = Instant::now();

                                // Then the orphans this block unblocks.
                                drop(bc);
                                resolve_orphans(blockchain, orphan_pool, block_seen, peer_scores)
                                    .await;
                            }
                            Ok(false) => { /* duplicate, already had block */ }
                            Err(crate::error::BlockchainError::ReorgRefused(reason)) => {
                                // No penalty, as for a full block (D3b-5).
                                warn!(
                                    "Block #{} from {} refused: {}",
                                    block.header.block_number, from_addr, reason
                                );
                            }
                            Err(e) => {
                                warn!("Failed to add reconstructed block: {}", e);
                                // As for a full block: forget the declared hash and
                                // penalize the sender.
                                block_seen.write().await.remove(&block.hash);
                                let mut scores = peer_scores.write().await;
                                penalize_peer(&mut scores, &from_addr, PenaltyReason::InvalidBlock);
                            }
                        }
                    }
                }
            }

            // If reconstruction succeeded, relay the block
            if let Some(block) = reconstructed_block {
                // Relay block to random subset of peers (fanout)
                // Don't relay to the peer we received it from
                relay_block_to_peers(
                    &block,
                    from_addr,
                    peers,
                    _gossip_streams,
                    block_seen,
                    mining_manager,
                )
                .await;
            }

            // If reconstruction failed, request full block
            if !rebuilt {
                // Nothing received so far is tied to the hash, so it is not seen yet: a
                // made-up compact block must not hide the real one from another peer.
                block_seen.write().await.remove(&block_hash);
                if !block_requests
                    .ask_now(block_hash, from_addr, blockchain, orphan_pool)
                    .await
                {
                    return Ok(());
                }
                debug!(
                    "[COMPACT_MISS] Requesting full block 0x{} from peer {}",
                    hex::encode(&block_hash.0[..8]),
                    from_addr
                );
                let request = NetworkMessage::RequestBlocksByHash {
                    hashes: vec![block_hash],
                };
                let data = bincode::serialize(&timestamped(request))?;
                write_framed(&mut *send_stream.lock().await, &data)
                    .await
                    .map_err(crate::error::BlockchainError::Network)?;
            }
        }
        NetworkMessage::NewTransaction { transaction } => {
            // QUA-005: Transaction deduplication guard
            // Check if we've already seen this transaction (deduplication)
            // 1. Check tx_seen cache (tracks all seen tx hashes)
            // 2. Note: Pool deduplication handled by tx_seen mirroring pool contents
            // 3. Note: Recent block history check would require blockchain.recent_tx_hashes access
            {
                let mut tx_seen = tx_seen.write().await;
                if tx_seen.contains_key(&transaction.hash) {
                    debug!(
                        "Duplicate transaction {} rejected",
                        hex::encode(&transaction.hash.0[..8])
                    );
                    return Ok(());
                }
                // Mark as seen before processing (atomic insert + cleanup)
                tx_seen.insert(transaction.hash, Instant::now());
                // Evict old entries if cache is full
                evict_seen_cache(&mut tx_seen, 10_000);
            }

            debug!(
                "Received transaction 0x{} from {}",
                hex::encode(&transaction.hash.0[..8]),
                from_addr
            );

            // Add transaction to mining pool if mining manager is available
            if let Some(mining_mgr) = mining_manager {
                let claimed_hash = transaction.hash;
                // A costly signature (SQIsign, SLH-DSA) is checked only within the
                // sender's per-IP budget. Over budget is dropped without a penalty and
                // forgotten, so the transaction can still arrive from another peer.
                let surcharge = crate::blockchain::signature_surcharge(&transaction);
                if surcharge > 0
                    && !peer_scores.write().await.spend_signature_budget(
                        &from_addr,
                        surcharge,
                        Instant::now(),
                    )
                {
                    debug!(
                        "Dropping transaction 0x{} from {}: signature budget spent",
                        hex::encode(&claimed_hash.0[..8]),
                        from_addr
                    );
                    tx_seen.write().await.remove(&claimed_hash);
                    return Ok(());
                }
                match mining_mgr.add_transaction(transaction.clone()).await {
                    // A valid transaction the pool cannot take now (already held,
                    // already mined, nonce too far ahead): drop it, no penalty.
                    Err(crate::error::BlockchainError::PoolRejected(reason)) => {
                        debug!(
                            "Dropping relayed transaction 0x{} from {}: {}",
                            hex::encode(&claimed_hash.0[..8]),
                            from_addr,
                            reason
                        );
                        tx_seen.write().await.remove(&claimed_hash);
                    }
                    Err(e) => {
                        warn!("Failed to add received transaction to pool: {}", e);
                        // The hash was claimed by the sender, not verified. Forget it so
                        // an invalid copy cannot block the genuine transaction with that hash.
                        tx_seen.write().await.remove(&claimed_hash);
                        // Penalize peer for sending invalid transaction
                        let mut scores = peer_scores.write().await;
                        penalize_peer(&mut scores, &from_addr, PenaltyReason::InvalidTransaction);
                    }
                    Ok(()) => {
                        debug!("Transaction added to pool");
                        tx_relay.forward(transaction, from_addr).await;
                    }
                }
            } else {
                warn!("No mining manager available - transaction not added to pool");
            }
        }
        // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
        // Headers-first sync removed as dead code — DAG block structure makes
        // header-only validation insufficient.
        NetworkMessage::RequestBlocksByHash { hashes }
        | NetworkMessage::RequestMissingParents { hashes } => {
            // A node asks for one block, or for the missing parents of one.
            if hashes.len() > crate::blockchain::MAX_PARENT_HASHES {
                warn!(
                    "Ignoring request from {} for {} blocks by hash (max {})",
                    from_addr,
                    hashes.len(),
                    crate::blockchain::MAX_PARENT_HASHES
                );
                return Ok(());
            }
            let blocks = blocks_for_reply(&*blockchain.read().await, &hashes, MAX_REPLY_BYTES);
            debug!(
                "SYNC: Sending {} of {} requested blocks to {}",
                blocks.len(),
                hashes.len(),
                from_addr
            );
            let data = bincode::serialize(&timestamped(NetworkMessage::Blocks { blocks }))?;

            write_framed(&mut *send_stream.lock().await, &data)
                .await
                .map_err(crate::error::BlockchainError::Network)?;
        }
        NetworkMessage::Blocks { blocks } => {
            debug!(
                "SYNC: Received {} blocks from {} for sync",
                blocks.len(),
                from_addr
            );
            // A reply holds at most the blocks one request can name.
            if blocks.len() > crate::blockchain::MAX_PARENT_HASHES {
                warn!(
                    "Ignoring {} blocks in one message from {} (max {})",
                    blocks.len(),
                    from_addr,
                    crate::blockchain::MAX_PARENT_HASHES
                );
                return Ok(());
            }

            // Partition detection: Check peer divergence (peer ahead of us)
            if let Some(highest_block) = blocks.iter().max_by_key(|b| b.header.block_number) {
                let local_height = local_tip_height.load(Ordering::Relaxed);
                let peer_height = highest_block.header.block_number;
                if peer_height > local_height + PARTITION_PEER_DIVERGENCE_BLOCKS {
                    let diff = peer_height.saturating_sub(local_height);
                    warn!(
                        "[PARTITION] Peer {} is {} blocks ahead (local: {}, peer: {}) - syncing",
                        from_addr, diff, local_height, peer_height
                    );
                }
            }

            // CRITICAL FIX: Don't hold write lock for entire sync operation
            // Sort blocks first WITHOUT holding any lock
            let mut sorted_blocks = blocks;
            sorted_blocks.sort_by_key(|b| b.header.block_number);

            let mut blocks_added = 0;
            let mut blocks_failed = 0;
            let mut blocks_orphaned = 0;

            // Track the highest block added for partition recovery
            let mut highest_added: Option<u64> = None;

            // Track the highest block number in the received batch for sync advancement
            // Used when all blocks are orphaned to advance past current batch

            // Process blocks ONE AT A TIME, releasing lock between each
            // This allows mining to interleave and prevents lock starvation
            for block in sorted_blocks {
                // A block already held costs nothing to skip; anything else is checked
                // off the chain lock (H-2).
                if blockchain
                    .read()
                    .await
                    .get_block_by_hash(&block.hash)
                    .is_some()
                {
                    continue;
                }
                let Some(checked) =
                    check_peer_block(&block, forks, from_addr, block_seen, peer_scores).await
                else {
                    blocks_failed += 1;
                    if is_peer_banned(&*peer_scores.read().await, &from_addr) {
                        break;
                    }
                    continue;
                };
                let mut orphan = None;
                // Acquire lock, check, add, release - for EACH block
                let result = {
                    let mut bc = blockchain.write().await;

                    // Check if we already have this block
                    if bc.get_block_by_hash(&block.hash).is_some() {
                        continue; // Already have it - lock released here
                    }

                    // Check if all parents are available
                    let all_parents_available = block
                        .header
                        .parent_hashes
                        .iter()
                        .all(|parent_hash| bc.get_block_by_hash(parent_hash).is_some());

                    if all_parents_available {
                        match bc.add_checked_block(checked).await {
                            Ok(true) => Ok(Some(true)),
                            Ok(false) => Ok(Some(false)), // duplicate
                            Err(e) => Err(e),
                        }
                    } else {
                        orphan = Some((checked, bc.latest_block_number()));
                        Ok(None) // Missing parents
                    }
                    // Lock released here at end of scope
                };

                match result {
                    Ok(Some(true)) => {
                        blocks_added += 1;
                        let mut seen = block_seen.write().await;
                        seen.insert(block.hash, Instant::now());
                        evict_seen_cache(&mut seen, 10_000);
                        drop(seen);
                        // Track highest block for partition recovery
                        highest_added =
                            Some(highest_added.map_or(block.header.block_number, |h| {
                                h.max(block.header.block_number)
                            }));
                    }
                    Ok(Some(false)) => { /* duplicate */ }
                    Ok(None) => {
                        if let Some((checked, tip)) = orphan {
                            store_orphan(orphan_pool, block_seen, checked, from_addr, tip).await;
                            blocks_orphaned += 1;
                        }
                    }
                    Err(crate::error::BlockchainError::ReorgRefused(reason)) => {
                        // No penalty, as for a gossiped block (D3b-5).
                        warn!(
                            "Block #{} from {} refused: {}",
                            block.header.block_number, from_addr, reason
                        );
                        blocks_failed += 1;
                    }
                    Err(e) => {
                        warn!("Failed to add block #{}: {}", block.header.block_number, e);
                        blocks_failed += 1;
                        // As for a gossiped block: forget the declared hash and
                        // penalize the sender.
                        block_seen.write().await.remove(&block.hash);
                        let mut scores = peer_scores.write().await;
                        penalize_peer(&mut scores, &from_addr, PenaltyReason::InvalidBlock);
                        if is_peer_banned(&scores, &from_addr) {
                            break;
                        }
                    }
                }

                // Yield to allow mining and other tasks to run
                tokio::task::yield_now().await;
            }

            // Partition recovery: Update state after batch processing
            if let Some(highest) = highest_added {
                // Update local tip height
                local_tip_height.fetch_max(highest, Ordering::Relaxed);

                // Check if we were in a partition
                let was_partitioned = partition_detected.swap(false, Ordering::Relaxed);
                if was_partitioned {
                    let partition_start_time = *partition_start.read().await;
                    if let Some(start) = partition_start_time {
                        let duration_secs = start.elapsed().as_secs();
                        warn!("[PARTITION] Recovery detected after {}s partition - resuming normal operation", duration_secs);
                    }
                    *partition_start.write().await = None;
                }

                // Update last_block_received timestamp
                *last_block_received.write().await = Instant::now();
            }

            if blocks_added > 0 || blocks_failed > 0 {
                debug!(
                    "SYNC: +{} added, {} orphaned, {} failed",
                    blocks_added, blocks_orphaned, blocks_failed
                );
            }

            // Track blocks delivered from this peer for reputation scoring
            if blocks_added > 0 {
                let mut scores = peer_scores.write().await;
                if let Some(score) = scores.get_mut(&from_addr) {
                    score.blocks_delivered += blocks_added as u64;
                }
            }

            // After adding blocks, add the orphans they unblock.
            if blocks_added > 0 {
                resolve_orphans(blockchain, orphan_pool, block_seen, peer_scores).await;
            }

            // Blocks whose parents are still missing mean the peer has a branch this
            // node lacks: the sync task fetches it by locator (D3b-5).
            if blocks_orphaned > 0 {
                sync_wanted.lock().await.insert(from_addr);
            }
        }
        NetworkMessage::Ping { nonce } => {
            // Respond with authenticated Pong echoing the nonce back
            let response = NetworkMessage::Pong { nonce };
            let authenticated = timestamped(response);
            let data = bincode::serialize(&authenticated)?;
            write_framed(&mut *send_stream.lock().await, &data)
                .await
                .map_err(crate::error::BlockchainError::Network)?;
        }
        NetworkMessage::Pong { nonce } => {
            // Latency measurement: calculate RTT from ping timestamp
            let mut scores = peer_scores.write().await;
            if let Some(score) = scores.get_mut(&from_addr) {
                // Rate-limit pong responses: reject if less than 1 second since last pong
                let now = Instant::now();
                if let Some(last_pong) = score.last_pong_time {
                    if now.duration_since(last_pong).as_secs() < PONG_RATE_LIMIT_SECS {
                        debug!("Rate-limited pong from peer {}", from_addr);
                        return Ok(());
                    }
                }

                // Verify this pong matches our pending ping
                if score.pending_ping_nonce == Some(nonce) {
                    if let Some(ping_sent) = score.ping_sent_at {
                        let mut rtt_ms =
                            Instant::now().duration_since(ping_sent).as_millis() as u64;

                        // Clamp latency to reasonable bounds
                        if rtt_ms < LATENCY_MIN_MS {
                            warn!(
                                "Suspiciously low latency {}ms from peer {}, clamping",
                                rtt_ms, from_addr
                            );
                            rtt_ms = LATENCY_MIN_MS;
                        }
                        if rtt_ms > LATENCY_MAX_MS {
                            rtt_ms = LATENCY_MAX_MS;
                        }

                        // Update latency measurement
                        score.latency_ms = Some(rtt_ms);

                        // Add to samples (keep last 5)
                        score.latency_samples.push(rtt_ms);
                        if score.latency_samples.len() > 5 {
                            score.latency_samples.remove(0);
                        }

                        // Calculate median (more resistant to gaming than average)
                        let mut sorted = score.latency_samples.clone();
                        sorted.sort();
                        let median_ms = sorted[sorted.len() / 2];

                        // Update last pong time for rate limiting
                        score.last_pong_time = Some(now);

                        // Clear pending ping state
                        score.ping_sent_at = None;
                        score.pending_ping_nonce = None;

                        debug!(
                            "Peer {} RTT: {}ms (median: {}ms)",
                            from_addr, rtt_ms, median_ms
                        );
                    }
                }
            }
        }
        NetworkMessage::RequestPeers => {
            // Rate limiting: don't process RequestPeers more than once per minute from the same peer
            let now = Instant::now();
            let mut should_process = true;
            {
                let mut request_times = peer_request_peers_time.write().await;
                if let Some(last_time) = request_times.get(&from_addr) {
                    if now.duration_since(*last_time) < std::time::Duration::from_secs(60) {
                        should_process = false;
                        debug!(
                            "Rate limiting RequestPeers from {} (last request was < 60s ago)",
                            from_addr
                        );
                    }
                }
                if should_process {
                    request_times.insert(from_addr, now);
                }
            }

            if should_process {
                // Collect up to 20 known peer addresses from advertised addresses
                // Exclude the requester and any banned peers
                // Prefer peers from diverse /16 subnets to help prevent eclipse attacks
                let advertised = peer_advertised_addrs.read().await;
                let scores = peer_scores.read().await;

                // First, collect all eligible peers with their connection addresses
                let eligible_peers: Vec<(SocketAddr, String)> = advertised
                    .iter()
                    .filter(|(conn_addr, _)| {
                        // Exclude the requester
                        if **conn_addr == from_addr {
                            return false;
                        }
                        // Exclude banned peers
                        if let Some(score) = scores.get(*conn_addr) {
                            if score.is_banned() {
                                return false;
                            }
                        }
                        true
                    })
                    // Only addresses the requester could reach
                    .filter(|(_, adv_addr)| {
                        adv_addr
                            .parse::<SocketAddr>()
                            .is_ok_and(|a| peer_exchange_allows(&a, &from_addr))
                    })
                    .map(|(conn_addr, adv_addr)| (*conn_addr, adv_addr.clone()))
                    .collect();

                drop(scores);

                // Group peers by /16 subnet for diversity selection
                let mut peers_by_subnet: HashMap<Option<[u8; 2]>, Vec<String>> = HashMap::new();
                for (conn_addr, adv_addr) in eligible_peers {
                    let subnet = subnet_prefix_16(&conn_addr);
                    peers_by_subnet.entry(subnet).or_default().push(adv_addr);
                }

                // Select peers to maximize subnet diversity:
                // Take one peer from each subnet first, then cycle through subnets
                let mut peer_list: Vec<String> = Vec::new();

                // Separate IPv6/localhost (None subnet) from IPv4 subnets
                let special_peers = peers_by_subnet.remove(&None).unwrap_or_default();
                let special_peers_count = special_peers.len();
                let mut subnet_entries: Vec<(Option<[u8; 2]>, Vec<String>)> =
                    peers_by_subnet.into_iter().collect();

                // Add IPv6/localhost peers first (they're exempt from subnet limits)
                for peer in special_peers {
                    if peer_list.len() >= MAX_PEERS_SHARED {
                        break;
                    }
                    peer_list.push(peer);
                }

                // Round-robin through subnets to maximize diversity
                let mut round = 0;
                while peer_list.len() < MAX_PEERS_SHARED {
                    let mut added_in_round = 0;
                    for (_, peers_in_subnet) in &mut subnet_entries {
                        if peer_list.len() >= MAX_PEERS_SHARED {
                            break;
                        }
                        if round < peers_in_subnet.len() {
                            peer_list.push(peers_in_subnet[round].clone());
                            added_in_round += 1;
                        }
                    }
                    if added_in_round == 0 {
                        break; // No more peers to add
                    }
                    round += 1;
                }

                drop(advertised);

                if !peer_list.is_empty() {
                    info!(
                        "Sharing {} peers with {} (from {} different subnets)",
                        peer_list.len(),
                        from_addr,
                        subnet_entries.len() + if special_peers_count == 0 { 0 } else { 1 }
                    );
                }

                let response = NetworkMessage::Peers {
                    addresses: peer_list,
                };
                let authenticated = timestamped(response);
                let data = bincode::serialize(&authenticated)?;
                write_framed(&mut *send_stream.lock().await, &data)
                    .await
                    .map_err(crate::error::BlockchainError::Network)?;
            }
        }
        NetworkMessage::Peers { addresses } => {
            // Only the answer to this node's own `RequestPeers`, once. A peer sending
            // lists unasked could keep the dial queue full of addresses that never
            // answer, each holding a dial for the whole connect timeout.
            if !peers_asked.write().await.remove(&from_addr) {
                debug!("Ignoring a peer list {} sent unasked", from_addr);
                return Ok(());
            }
            // Parse and filter addresses
            let mut received_peers: Vec<SocketAddr> = addresses
                .iter()
                .take(MAX_PEERS_SHARED)
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .filter(|&a| a != listen_addr) // Filter listen_addr
                .filter(|a| peer_exchange_allows(a, &from_addr)) // No private addresses from public peers
                .collect();

            // Get current subnet counts for diversity checking
            let subnet_counts = {
                // We need to access subnet_peer_counts from the NetworkManager
                // Since it's not directly passed to process_message, we'll use peers to estimate
                // For now, we'll check against already-connected peers' subnets
                let peers_guard = peers.read().await;
                let mut counts: HashMap<[u8; 2], usize> = HashMap::new();
                for peer_addr in peers_guard.iter() {
                    if let Some(prefix) = subnet_prefix_16(peer_addr) {
                        *counts.entry(prefix).or_insert(0) += 1;
                    }
                }
                counts
            };

            // Detect Sybil signal: >50% of addresses from same /16 subnet
            if !received_peers.is_empty() {
                let mut response_subnets: HashMap<[u8; 2], usize> = HashMap::new();
                for addr in &received_peers {
                    if let Some(prefix) = subnet_prefix_16(addr) {
                        *response_subnets.entry(prefix).or_insert(0) += 1;
                    }
                }
                for (prefix, count) in &response_subnets {
                    if *count > received_peers.len() / 2 {
                        warn!(
                            "Sybil signal: peer {} sent {}% of addresses from subnet {}.{}.0.0/16",
                            from_addr,
                            count * 100 / received_peers.len(),
                            prefix[0],
                            prefix[1]
                        );
                    }
                }
            }

            // Jaccard similarity Sybil detection
            // Store the peer list received from this peer and compare against other peers
            {
                let peer_set: HashSet<SocketAddr> = received_peers.iter().cloned().collect();

                // Compare against stored lists from other peers (cross-subnet only)
                let sender_subnet = subnet_prefix_16(&from_addr);
                let lists = peer_exchange_lists.read().await;

                for (other_addr, other_set) in lists.iter() {
                    if other_addr == &from_addr {
                        continue; // Skip self-comparison
                    }

                    // Only compare peers from DIFFERENT /16 subnets
                    // Same-subnet peers naturally share similar views
                    let other_subnet = subnet_prefix_16(other_addr);
                    if sender_subnet == other_subnet {
                        continue;
                    }

                    let similarity = jaccard_similarity(&peer_set, other_set);

                    if similarity > JACCARD_SYBIL_THRESHOLD {
                        warn!("Strong Sybil signal: peers {} and {} have {:.0}% peer list overlap (cross-subnet)",
                              from_addr, other_addr, similarity * 100.0);

                        // Logged only. In a small network honest peers know the same
                        // addresses, and a peer can copy another's list to frame it.
                    } else if similarity > JACCARD_WARNING_THRESHOLD {
                        warn!("Sybil warning: peers {} and {} have {:.0}% peer list overlap (cross-subnet)",
                              from_addr, other_addr, similarity * 100.0);
                    }
                }
                drop(lists);

                // Store this peer's list for future comparisons
                peer_exchange_lists
                    .write()
                    .await
                    .insert(from_addr, peer_set);
            }

            // Sort peers by diversity preference:
            // 1. Peers from new /16 subnets (not in subnet_counts) get highest priority
            // 2. Peers from subnets with fewer existing connections get next priority
            // 3. Peers from saturated subnets (>= MAX_PEERS_PER_SUBNET_16) are skipped
            received_peers.sort_by_cached_key(|addr| {
                if let Some(prefix) = subnet_prefix_16(addr) {
                    let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
                    if count >= MAX_PEERS_PER_SUBNET_16 {
                        // Saturated subnet - lowest priority (sort to end)
                        usize::MAX
                    } else {
                        // Lower count = higher priority
                        count
                    }
                } else {
                    // IPv6 or localhost - exempt from subnet limits, highest priority
                    0
                }
            });

            // Filter out already-connected peers
            // Keep as HashSet reference for O(1) contains check instead of collecting to Vec
            let already = peers.read().await;
            let to_connect: Vec<SocketAddr> = received_peers
                .into_iter()
                .filter(|a| !already.contains(a))
                .filter(|addr| {
                    // Skip peers from saturated subnets
                    if let Some(prefix) = subnet_prefix_16(addr) {
                        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
                        if count >= MAX_PEERS_PER_SUBNET_16 {
                            debug!(
                                "Skipping peer {} from saturated subnet {}.{}.0.0/16",
                                addr, prefix[0], prefix[1]
                            );
                            return false;
                        }
                    }
                    true
                })
                .collect();
            drop(already); // Release lock before next peers.read() in loop

            if !to_connect.is_empty() {
                info!(
                    "Peer exchange: received {} peer address(es) from {}, connecting to {} new",
                    addresses.len(),
                    from_addr,
                    to_connect.len()
                );
            }

            if let Some(tx) = peer_connect_tx {
                for addr in to_connect {
                    // Check max_peers capacity (re-check each iteration since we're connecting)
                    let current_peer_count = peers.read().await.len();
                    let max_allowed = max_peers.map(|m| m as usize).unwrap_or(usize::MAX);

                    if current_peer_count >= max_allowed {
                        info!(
                            "At max peers ({}/{}), skipping peer exchange connections",
                            current_peer_count, max_allowed
                        );
                        break; // Break instead of continue since we're at capacity
                    }

                    info!("Peer exchange: connecting to discovered peer {}", addr);
                    if let Err(e) = tx.try_send(addr) {
                        debug!(
                            "Peer exchange: failed to queue connection to {}: {}",
                            addr, e
                        );
                    }
                }
            }
        }
        NetworkMessage::GetMissingTransactions { .. }
        | NetworkMessage::MissingTransactions { .. } => {
            debug!("Ignoring a missing-transactions message from {}", from_addr);
        }
    }

    Ok(())
}

/// Relay a block to a random subset of peers (fanout-based propagation with compact blocks)
///
/// Uses k = max(3, sqrt(peer_count)) for block relay fanout.
/// Excludes the source peer (the one we received the block from).
/// Sends compact block format for bandwidth efficiency.
pub(super) async fn relay_block_to_peers(
    block: &Block,
    source_peer: SocketAddr,
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    _block_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    mining_manager: Option<&Arc<crate::mining::MiningManager>>,
) {
    let peers_guard = peers.read().await;
    let peer_count = peers_guard.len();

    if peer_count <= 1 {
        // No other peers to relay to
        return;
    }

    // Calculate fanout: k = max(3, sqrt(peer_count))
    let fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);

    // Collect peers excluding the source
    let mut peer_list: Vec<SocketAddr> = peers_guard
        .iter()
        .copied()
        .filter(|&p| p != source_peer)
        .collect();

    drop(peers_guard); // Release read lock

    if peer_list.is_empty() {
        return;
    }

    // Shuffle for random selection using thread-safe random
    peer_list.sort_by_cached_key(|_| rand::random::<u64>());

    // Select random subset
    let selected_peers: Vec<SocketAddr> = peer_list.into_iter().take(fanout).collect();

    debug!(
        "[RELAY] Relaying block #{} to {}/{} peers (excluded sender {})",
        block.header.block_number,
        selected_peers.len(),
        peer_count,
        source_peer
    );

    // Create the relay message - use compact block if mining_manager is available
    let message = if let Some(mining_mgr) = mining_manager {
        // Get mempool hashes for compact block creation
        let mempool_hashes = mining_mgr
            .pooled_among(block.transactions.iter().map(|tx| tx.hash))
            .await;
        let compact_block = sync::CompactBlock::from_block(block, &mempool_hashes);
        NetworkMessage::NewCompactBlock { compact_block }
    } else {
        // Fall back to full block if no mining manager
        NetworkMessage::NewBlock {
            block: block.clone(),
        }
    };

    let data = match bincode::serialize(&timestamped(message)) {
        Ok(d) => d,
        Err(e) => {
            warn!("[RELAY] Failed to serialize message: {}", e);
            return;
        }
    };

    // Send to selected peers using stored connections
    for (peer_addr, result) in
        write_gossip_to_all(gossip_streams, &selected_peers, MSG_FRAME_PLAINTEXT, &data).await
    {
        match result {
            Ok(true) => debug!(
                "[RELAY] Block #{} relayed to {}",
                block.header.block_number, peer_addr
            ),
            Ok(false) => {}
            Err(e) => warn!("[RELAY] Failed to send block to {}: {}", peer_addr, e),
        }
    }
}
