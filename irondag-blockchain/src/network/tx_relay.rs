//! Forwards transactions received from a peer to the node's other peers.

use super::{timestamped, write_gossip, GossipStream, NetworkMessage, MSG_FRAME_PLAINTEXT};
use crate::blockchain::Transaction;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use tokio::sync::Mutex;
use tracing::{debug, warn};

/// Most bytes of transactions that may wait to go to one peer: about 2,200 ML-DSA-87
/// transfers of 7.4 KB. A transaction that would pass it is not forwarded to that
/// peer. It stays in this node's pool, and still goes to the other peers.
const MAX_QUEUED_BYTES: u64 = 16 * 1024 * 1024;

/// Transactions waiting to go to one peer, oldest first, with their sizes.
#[derive(Default)]
struct PeerQueue {
    waiting: VecDeque<(Arc<Transaction>, u64)>,
    bytes: u64,
    /// Transactions not queued because the queue was full.
    refused: u64,
}

/// Sends the transactions a node received from a peer on to its other peers.
///
/// Each peer has its own queue and at most one task writing from it. A gossip write
/// can take 20 s (`write_gossip`), so it must not run in the task that reads the
/// peer the transaction came from, and a slow peer must not hold up the others. The
/// queue is bounded by `MAX_QUEUED_BYTES`. One writer per peer also keeps a sender's
/// transactions in order, and never puts more than one write in line for a stream.
pub(super) struct TxRelay {
    streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    /// A peer has an entry exactly while a task is writing to it. Never locked
    /// across an await.
    queues: StdMutex<HashMap<SocketAddr, PeerQueue>>,
}

impl TxRelay {
    pub(super) fn new(streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>>) -> Self {
        Self {
            streams,
            queues: StdMutex::default(),
        }
    }

    fn queues(&self) -> MutexGuard<'_, HashMap<SocketAddr, PeerQueue>> {
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue a transaction the pool accepted for up to max(3, sqrt(peers)) random
    /// peers, never `source`, which sent it. Does not wait for any write. Only peers
    /// with a gossip stream are picked: the known peers can include addresses this
    /// node is not connected to.
    pub(super) async fn forward(self: &Arc<Self>, tx: Transaction, source: SocketAddr) {
        let mut peers: Vec<SocketAddr> = self.streams.lock().await.keys().copied().collect();
        let fanout = std::cmp::max(3, (peers.len() as f64).sqrt() as usize);
        peers.retain(|peer| *peer != source);
        if peers.is_empty() {
            return;
        }
        peers.sort_by_cached_key(|_| rand::random::<u64>());
        peers.truncate(fanout);

        let size = match bincode::serialized_size(&tx) {
            Ok(size) => size,
            Err(e) => {
                warn!("[RELAY] Failed to size transaction: {}", e);
                return;
            }
        };
        let tx = Arc::new(tx);
        for peer in peers {
            self.enqueue(peer, tx.clone(), size);
        }
    }

    /// Queue a transaction for `peer`, and start its writer if none is running.
    fn enqueue(self: &Arc<Self>, peer: SocketAddr, tx: Arc<Transaction>, size: u64) {
        let mut queues = self.queues();
        let writer_running = queues.contains_key(&peer);
        let queue = queues.entry(peer).or_default();
        if queue.bytes + size > MAX_QUEUED_BYTES {
            if queue.refused == 0 {
                warn!(
                    "[RELAY] {} transactions wait to go to {}: not forwarding more to it until some are sent",
                    queue.waiting.len(),
                    peer
                );
            }
            queue.refused += 1;
        } else {
            queue.bytes += size;
            queue.waiting.push_back((tx, size));
        }
        drop(queues);
        if !writer_running {
            tokio::spawn(self.clone().write_queue(peer));
        }
    }

    /// Write `peer`'s queue to it until the queue is empty or its stream is gone.
    async fn write_queue(self: Arc<Self>, peer: SocketAddr) {
        while let Some(tx) = self.next(peer) {
            // Stamped with the time now, not when it was queued: a peer drops a
            // message sent more than five minutes ago.
            let message = timestamped(NetworkMessage::NewTransaction {
                transaction: Arc::unwrap_or_clone(tx),
            });
            let data = match bincode::serialize(&message) {
                Ok(data) => data,
                Err(e) => {
                    warn!("[RELAY] Failed to serialize transaction: {}", e);
                    continue;
                }
            };
            match write_gossip(&self.streams, peer, MSG_FRAME_PLAINTEXT, &data).await {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(queue) = self.queues().remove(&peer) {
                        debug!(
                            "[RELAY] No gossip stream to {}: {} transactions not forwarded to it",
                            peer,
                            queue.waiting.len() as u64 + queue.refused + 1
                        );
                    }
                    return;
                }
                Err(e) => warn!("[RELAY] Transaction not forwarded to {}: {}", peer, e),
            }
        }
    }

    /// Take the next transaction for `peer`. With none left the peer's entry goes,
    /// under the same lock, so the next one queued starts a new writer.
    fn next(&self, peer: SocketAddr) -> Option<Arc<Transaction>> {
        let mut queues = self.queues();
        let queue = queues.get_mut(&peer)?;
        if let Some((tx, size)) = queue.waiting.pop_front() {
            queue.bytes -= size;
            return Some(tx);
        }
        if queue.refused > 0 {
            warn!(
                "[RELAY] Caught up with {}: {} transactions were not forwarded to it",
                peer, queue.refused
            );
        }
        queues.remove(&peer);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::NetworkManager;
    use super::*;
    use crate::blockchain::Blockchain;
    use crate::mining::MiningManager;
    use crate::types::{Address, Hash};
    use std::time::Duration;
    use tokio::sync::RwLock;
    use tokio::time::{sleep, timeout};

    /// A network manager on a free local port with a mempool behind it. It does not
    /// dial the peers it hears of, so it has only the connections a test makes.
    struct TestPeer {
        network: NetworkManager,
        mining: Arc<MiningManager>,
        chain: Arc<RwLock<Blockchain>>,
        addr: SocketAddr,
    }

    impl TestPeer {
        async fn start() -> Self {
            crate::quic_transport::init_crypto_provider();
            let chain = Arc::new(RwLock::new(Blockchain::new()));
            let mining = Arc::new(MiningManager::new(chain.clone(), Address([9u8; 20])));
            let mut network = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());
            network.set_mining_manager(&mining);
            network.start().await.unwrap();
            let endpoint = network.quic_endpoint.read().await.clone().unwrap();
            Self {
                network,
                mining,
                chain,
                addr: endpoint.local_addr().unwrap(),
            }
        }

        /// Give the senders of `txs` what they need to pay: the pool refuses a
        /// transaction from an account that cannot.
        async fn fund(&self, txs: &[Transaction]) {
            let mut chain = self.chain.write().await;
            for tx in txs {
                chain.set_balance(tx.from, tx.value + tx.fee).unwrap();
            }
        }

        async fn streams(&self) -> usize {
            self.network.peer_gossip_streams.lock().await.len()
        }

        /// Connect to `other` and wait until each can push to the other.
        async fn connect(&self, other: &TestPeer) {
            let (mine, theirs) = (self.streams().await, other.streams().await);
            self.network.connect_peer(other.addr).await.unwrap();
            timeout(Duration::from_secs(10), async {
                while self.streams().await == mine || other.streams().await == theirs {
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("no gossip streams after connecting");
        }

        async fn holds(&self, txs: &[Transaction]) -> bool {
            let held = self.mining.get_mempool_hashes().await;
            txs.iter().all(|tx| held.contains(&tx.hash))
        }

        /// Wait until the pool holds all of `txs`.
        async fn wait_for(&self, txs: &[Transaction], limit: Duration) -> bool {
            timeout(limit, async {
                while !self.holds(txs).await {
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok()
        }

        /// Bytes this node has received on all its connections.
        async fn received(&self) -> u64 {
            let connections = self.network.peer_quic_connections.lock().await;
            connections
                .values()
                .map(|connection| connection.stats().udp_rx.bytes)
                .sum()
        }

        async fn invalid_transactions(&self) -> u64 {
            let scores = self.network.peer_scores.read().await;
            scores.values().map(|score| score.invalid_txs as u64).sum()
        }
    }

    /// A signed transfer from a new account.
    fn transfer(data: Vec<u8>) -> Transaction {
        let key = crate::pqc::PqAccount::new_dilithium3();
        let gas_limit = 21_000u64;
        let fee = gas_limit as u128 * crate::blockchain::MIN_BASE_FEE_PER_GAS;
        Transaction::with_data(
            key.address(),
            Address([2u8; 20]),
            1_000,
            fee,
            0,
            data,
            gas_limit,
        )
        .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
        .sign_pq(&key)
        .unwrap()
    }

    fn transfers(count: usize) -> Vec<Transaction> {
        (0..count).map(|_| transfer(vec![])).collect()
    }

    fn total_size(txs: &[Transaction]) -> u64 {
        txs.iter()
            .map(|tx| bincode::serialized_size(tx).unwrap())
            .sum()
    }

    /// After connecting, each node knows that the other can sync with each key once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connected_nodes_know_the_other_sends_keys_once() {
        let (a, b) = (TestPeer::start().await, TestPeer::start().await);
        assert!(!a.network.sends_keys_once(b.addr).await);
        a.connect(&b).await;
        let dialler = b.network.get_peers().await[0];
        timeout(Duration::from_secs(5), async {
            while !(a.network.sends_keys_once(b.addr).await
                && b.network.sends_keys_once(dialler).await)
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("both handshakes carry the capability");
    }

    /// In a line A to B to C, what A sends reaches C through B, and B sends none of
    /// it back to A. Load test 8 (2026-12-15) sent 77,109 transfers through a node
    /// connected to node A only, and node B mined 286 of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_transaction_crosses_a_line_of_three_nodes() {
        let (a, b, c) = (
            TestPeer::start().await,
            TestPeer::start().await,
            TestPeer::start().await,
        );
        a.connect(&b).await;
        b.connect(&c).await;
        sleep(Duration::from_millis(500)).await;
        let before = a.received().await;

        let txs = transfers(20);
        for node in [&b, &c] {
            node.fund(&txs).await;
        }
        for tx in &txs {
            a.network.broadcast_transaction(tx).await.unwrap();
        }
        assert!(
            c.wait_for(&txs, Duration::from_secs(20)).await,
            "C never got what A sent to B"
        );
        sleep(Duration::from_millis(500)).await;
        let back = a.received().await - before;
        let sent = total_size(&txs);
        assert!(back < sent / 2, "A sent {sent} bytes and got {back} back");
    }

    /// In a ring of four, every node gets every transaction, and each link carries
    /// it at most once each way: no node gets more than one copy per neighbour, and
    /// the copies stop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_ring_passes_each_transaction_round_once() {
        let mut ring = Vec::new();
        for _ in 0..4 {
            ring.push(TestPeer::start().await);
        }
        for i in 0..4 {
            ring[i].connect(&ring[(i + 1) % 4]).await;
        }
        sleep(Duration::from_millis(500)).await;
        let mut before = Vec::new();
        for node in &ring {
            before.push(node.received().await);
        }

        let txs = transfers(20);
        for node in &ring {
            node.fund(&txs).await;
        }
        for tx in &txs {
            ring[0].network.broadcast_transaction(tx).await.unwrap();
        }
        for (i, node) in ring.iter().enumerate().skip(1) {
            assert!(
                node.wait_for(&txs, Duration::from_secs(20)).await,
                "node {i} is missing transactions"
            );
        }
        sleep(Duration::from_secs(1)).await;
        // One copy from each of two neighbours, and a quarter for packet overhead.
        let most = 2 * total_size(&txs) * 5 / 4;
        for (i, node) in ring.iter().enumerate() {
            let got = node.received().await - before[i];
            assert!(got <= most, "node {i} got {got} bytes, over {most}");
        }
    }

    /// A transaction whose signature does not match stops at the node that got it:
    /// B counts it against A, and C never sees it. Its sender is funded, so the pool's
    /// cheap checks pass and the signature check is what refuses it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invalid_transaction_is_not_forwarded() {
        let (a, b, c) = (
            TestPeer::start().await,
            TestPeer::start().await,
            TestPeer::start().await,
        );
        a.connect(&b).await;
        b.connect(&c).await;

        let mut invalid = transfer(vec![]);
        invalid.value += 1;
        invalid.hash = Hash([7u8; 32]);
        for node in [&b, &c] {
            node.fund(std::slice::from_ref(&invalid)).await;
        }
        a.network.broadcast_transaction(&invalid).await.unwrap();
        // Sent after it on the same streams, so once C has this one, the invalid one
        // would have arrived too.
        let valid = transfers(1);
        for node in [&b, &c] {
            node.fund(&valid).await;
        }
        a.network.broadcast_transaction(&valid[0]).await.unwrap();
        assert!(
            c.wait_for(&valid, Duration::from_secs(20)).await,
            "C never got the valid transaction"
        );
        assert_eq!(b.invalid_transactions().await, 1);
        assert_eq!(c.invalid_transactions().await, 0);
    }

    /// A gossip stream that takes no writes while `stream` is locked, and the
    /// connection and endpoints that keep it open.
    async fn silent_stream() -> (SocketAddr, GossipStream, quinn::Connection, impl Sized) {
        crate::quic_transport::init_crypto_provider();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let peer = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                peer,
                "irondag",
            )
            .unwrap();
        let accepting = async { listener.accept().await.unwrap().await.unwrap() };
        let (dialed, accepted) = tokio::join!(connecting, accepting);
        let dialed = dialed.unwrap();
        let (send, recv) = dialed.open_bi().await.unwrap();
        let stream = Arc::new(Mutex::new(send));
        (peer, stream, accepted, (dialed, recv, dialer, listener))
    }

    /// A peer that takes no writes holds up neither the node that sends B the
    /// transactions nor B's other peer. Each write to it waits 10 s, so waiting for
    /// them before reading A's next message would take 50 s.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stalled_peer_does_not_hold_up_the_sender() {
        let (a, b, c) = (
            TestPeer::start().await,
            TestPeer::start().await,
            TestPeer::start().await,
        );
        a.connect(&b).await;
        b.connect(&c).await;
        let (stalled, stream, _accepted, _open) = silent_stream().await;
        b.network
            .peer_gossip_streams
            .lock()
            .await
            .insert(stalled, stream.clone());
        let _busy = stream.lock().await;

        let txs = transfers(5);
        for node in [&b, &c] {
            node.fund(&txs).await;
        }
        for tx in &txs {
            a.network.broadcast_transaction(tx).await.unwrap();
        }
        let limit = Duration::from_secs(8);
        assert!(b.wait_for(&txs, limit).await, "B stopped reading from A");
        assert!(c.wait_for(&txs, limit).await, "C waited for a stalled peer");
    }

    /// The queue for a peer that takes no writes stops at `MAX_QUEUED_BYTES`; what
    /// is past it is refused and counted. Once the peer reads, what was queued goes
    /// out and the queue goes away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_queue_for_a_stalled_peer_is_bounded() {
        let (peer, stream, accepted, _open) = silent_stream().await;
        let streams = Arc::new(Mutex::new(HashMap::from([(peer, stream.clone())])));
        let relay = Arc::new(TxRelay::new(streams));
        let source: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let busy = stream.lock().await;
        let tx = transfer(vec![0u8; 1024 * 1024]);
        for _ in 0..40 {
            relay.forward(tx.clone(), source).await;
        }
        {
            let queues = relay.queues();
            let queue = &queues[&peer];
            assert!(queue.bytes <= MAX_QUEUED_BYTES);
            // One may already be with the writer.
            let kept = 40 - queue.refused;
            assert!((15..=16).contains(&kept), "kept {kept} of 40");
        }

        drop(busy);
        let reader = tokio::spawn(async move {
            let (_send, mut recv) = accepted.accept_bi().await.unwrap();
            let mut buffer = vec![0u8; 64 * 1024];
            while let Ok(Some(_)) = recv.read(&mut buffer).await {}
        });
        timeout(Duration::from_secs(20), async {
            while relay.queues().contains_key(&peer) {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the queue never emptied");
        reader.abort();
    }

    /// With no stream left to a peer, what waits for it is let go, and nothing more
    /// is queued for it. A transaction from the only peer goes nowhere.
    #[tokio::test]
    async fn nothing_waits_for_a_peer_without_a_stream() {
        let (peer, stream, _accepted, _open) = silent_stream().await;
        let streams = Arc::new(Mutex::new(HashMap::from([(peer, stream)])));
        let relay = Arc::new(TxRelay::new(streams.clone()));
        let tx = transfer(vec![]);

        relay.forward(tx.clone(), peer).await;
        assert!(relay.queues().is_empty(), "sent back to its source");

        streams.lock().await.clear();
        for _ in 0..3 {
            relay.enqueue(peer, Arc::new(tx.clone()), 1);
        }
        timeout(Duration::from_secs(5), async {
            while !relay.queues().is_empty() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("transactions still wait for a peer that is gone");
        relay.forward(tx, "127.0.0.1:9".parse().unwrap()).await;
        assert!(relay.queues().is_empty());
    }
}
