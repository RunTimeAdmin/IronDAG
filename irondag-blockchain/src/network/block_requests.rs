//! Asks one peer at a time for a block announced in compact form.

use super::{sync, timestamped, write_gossip, GossipStream, NetworkMessage, MSG_FRAME_PLAINTEXT};
use crate::blockchain::Blockchain;
use crate::types::Hash;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, warn};

/// How long the first peer asked for a block has before the others are asked too.
pub(super) const BLOCK_REQUEST_WAIT: Duration = Duration::from_secs(2);

/// Most blocks tracked at once. Past it, each peer that announces a block is asked.
const MAX_TRACKED: usize = 1_000;

/// Blocks asked for and not here yet, each with the other peers that announced it.
///
/// A block this node can't rebuild from its pool is asked for in full. Several peers
/// announce the same block, and one copy is enough, so only the first is asked. That
/// peer may never answer, so the others are kept, and all of them are asked at once
/// when the block is not here after `BLOCK_REQUEST_WAIT`.
pub(super) struct BlockRequests {
    streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    waiting: Mutex<HashMap<Hash, Vec<SocketAddr>>>,
}

impl BlockRequests {
    pub(super) fn new(streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>>) -> Self {
        Self {
            streams,
            waiting: Mutex::default(),
        }
    }

    /// Whether to ask `peer` for the block now. If another peer was asked and still
    /// has time to answer, `peer` is kept for later and this is false.
    pub(super) async fn ask_now(
        self: &Arc<Self>,
        hash: Hash,
        peer: SocketAddr,
        blockchain: &Arc<RwLock<Blockchain>>,
        orphan_pool: &Arc<sync::OrphanPool>,
    ) -> bool {
        let mut waiting = self.waiting.lock().await;
        if let Some(others) = waiting.get_mut(&hash) {
            if !others.contains(&peer) {
                others.push(peer);
            }
            return false;
        }
        if waiting.len() >= MAX_TRACKED {
            return true;
        }
        waiting.insert(hash, Vec::new());
        drop(waiting);

        let requests = self.clone();
        let (blockchain, orphan_pool) = (blockchain.clone(), orphan_pool.clone());
        tokio::spawn(async move {
            tokio::time::sleep(BLOCK_REQUEST_WAIT).await;
            // Only a block this node holds counts. One marked seen may be a bad copy.
            let held = orphan_pool.is_orphan(&hash).await
                || blockchain.read().await.get_block_by_hash(&hash).is_some();
            let others = requests.waiting.lock().await.remove(&hash);
            if !held {
                requests.ask_all(hash, others.unwrap_or_default()).await;
            }
        });
        true
    }

    async fn ask_all(&self, hash: Hash, peers: Vec<SocketAddr>) {
        if peers.is_empty() {
            return;
        }
        debug!(
            "Block 0x{} not here after {:?}, asking {} more peers",
            hex::encode(&hash.0[..8]),
            BLOCK_REQUEST_WAIT,
            peers.len()
        );
        let request = NetworkMessage::RequestBlocksByHash { hashes: vec![hash] };
        let data = match bincode::serialize(&timestamped(request)) {
            Ok(data) => data,
            Err(e) => {
                warn!("Could not encode a block request: {}", e);
                return;
            }
        };
        // Together: a peer that takes no writes must not hold up the others.
        let writes = peers
            .iter()
            .map(|peer| write_gossip(&self.streams, *peer, MSG_FRAME_PLAINTEXT, &data));
        for (peer, result) in peers.iter().zip(futures::future::join_all(writes).await) {
            if let Err(e) = result {
                debug!("Block request to {} failed: {}", peer, e);
            }
        }
    }
}
