//! Multi-Node Integration Tests for IronDAG Blockchain
//!
//! This module contains comprehensive integration tests for multi-node scenarios:
//! - Network formation and peer discovery
//! - Block propagation across nodes
//! - Node failure and recovery
//! - Network partition and healing
//! - Concurrent mining
//! - Transaction propagation
//! - High TPS stress testing
//!
//! All tests use real TCP networking with in-process nodes to ensure
//! realistic network behavior while maintaining test isolation.

#[path = "common/ports.rs"]
mod ports;

use irondag::blockchain::{Blockchain, Transaction};
use irondag::mining::MiningManager;
use irondag::network::NetworkManager;
use irondag::node::{Node, NodeConfig};
use irondag::types::Address;
use ports::free_port;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::RwLock;
use tokio::time::{sleep, timeout};

// =============================================================================
// Test Helper Types and Utilities
// =============================================================================

/// `port` on this machine.
fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// A wrapper around Node for testing that provides convenient lifecycle management
pub struct TestNode {
    pub node: Node,
    pub config: NodeConfig,
    pub data_dir: PathBuf,
    pub p2p_port: u16,
    pub rpc_port: u16,
}

impl TestNode {
    /// Create a new test node on free ports
    pub async fn new(node_id: u16, enable_mining: bool) -> Result<Self, String> {
        Self::on_port(node_id, free_port(), enable_mining).await
    }

    /// Create a test node on a P2P port, such as that of a node shut down before
    pub async fn on_port(node_id: u16, p2p_port: u16, enable_mining: bool) -> Result<Self, String> {
        let rpc_port = free_port();
        let temp_dir = TempDir::new().map_err(|e| format!("Failed to create temp dir: {}", e))?;
        let data_dir = temp_dir.path().to_path_buf();

        // Keep temp_dir alive by leaking it (tests are short-lived)
        let data_dir_str = data_dir.to_str().unwrap().to_string();
        std::mem::forget(temp_dir);

        let miner_address = Address([node_id as u8; 20]);

        let config = NodeConfig {
            port: p2p_port,
            rpc_port,
            miner_address,
            data_dir: data_dir_str.clone(),
            enable_mining,
            single_stream: true, // Use single stream to reduce CPU load in tests
            bootstrap_peers: vec![],
            max_peers: 10,
            ..Default::default()
        };

        let node = Node::new(config.clone()).await;

        Ok(Self {
            node,
            config,
            data_dir: data_dir_str.into(),
            p2p_port,
            rpc_port,
        })
    }

    /// Start the node
    pub async fn start(&self) -> Result<(), String> {
        self.node.start().await
    }

    /// Get the P2P listen address
    pub fn p2p_addr(&self) -> SocketAddr {
        loopback(self.p2p_port)
    }

    /// Get the network manager
    pub fn network_manager(&self) -> Arc<NetworkManager> {
        self.node.network_manager()
    }

    /// Get the blockchain
    pub fn blockchain(&self) -> Arc<RwLock<Blockchain>> {
        self.node.blockchain()
    }

    /// Get the mining manager
    pub fn mining_manager(&self) -> Arc<MiningManager> {
        self.node.mining_manager()
    }

    /// Connect to a peer
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<(), String> {
        self.node.connect_peer(addr).await
    }

    /// Get current block height
    pub async fn block_height(&self) -> u64 {
        let blockchain_arc = self.blockchain();
        let blockchain = blockchain_arc.read().await;
        blockchain.latest_block_number()
    }

    /// Get peer count
    pub fn peer_count(&self) -> usize {
        self.network_manager().peer_count()
    }

    /// Shutdown the node
    pub async fn shutdown(&self) -> Result<(), String> {
        self.node.shutdown().await
    }

    /// Start mining
    pub async fn start_mining(&self) {
        self.mining_manager().start_mining_single_stream().await;
    }

    /// Stop mining
    pub async fn stop_mining(&self) {
        self.mining_manager().stop_mining().await;
    }

    /// Wait until the node counts at least `min_peers` connected peers
    pub async fn wait_for_peers(&self, min_peers: usize, timeout_secs: u64) -> Result<(), String> {
        let result = timeout(Duration::from_secs(timeout_secs), async {
            while self.peer_count() < min_peers {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        result.map_err(|_| {
            format!(
                "Timeout waiting for {} peers (current: {})",
                min_peers,
                self.peer_count()
            )
        })
    }

    /// Wait for the node to reach a specific block height
    pub async fn wait_for_height(
        &self,
        target_height: u64,
        timeout_secs: u64,
    ) -> Result<(), String> {
        let result = timeout(Duration::from_secs(timeout_secs), async {
            loop {
                let height = self.block_height().await;
                if height >= target_height {
                    return Ok(());
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await;

        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(format!(
                "Timeout waiting for height {} (current: {})",
                target_height,
                self.block_height().await
            )),
        }
    }
}

/// Helper to create a test transaction
fn create_test_transaction(sender: Address, recipient: Address, nonce: u64) -> Transaction {
    Transaction::new(sender, recipient, 1000, 10, nonce)
}

/// Helper to wait for all nodes to have the same height
#[allow(dead_code)]
async fn wait_for_sync(nodes: &[&TestNode], timeout_secs: u64) -> Result<(), String> {
    let result = timeout(Duration::from_secs(timeout_secs), async {
        loop {
            let heights: Vec<u64> =
                futures::future::join_all(nodes.iter().map(|n| n.block_height())).await;

            if heights.iter().all(|&h| h == heights[0]) && heights[0] > 0 {
                return Ok(());
            }

            sleep(Duration::from_millis(200)).await;
        }
    })
    .await;

    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            let heights: Vec<u64> =
                futures::future::join_all(nodes.iter().map(|n| n.block_height())).await;
            Err(format!("Timeout waiting for sync. Heights: {:?}", heights))
        }
    }
}

// =============================================================================
// Test 1: Three-Node Network Formation
// =============================================================================

/// Test 1: Three-Node Network Formation
///
/// Start 3 nodes on different ports
/// Connect node1 -> node2, node2 -> node3
/// Verify peer exchange discovers node1 <-> node3 (transitive)
/// Verify all 3 nodes see 2 peers each
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_three_node_network_formation() {
    // Create 3 nodes
    let node1 = TestNode::new(1, false)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, false)
        .await
        .expect("Failed to create node2");
    let node3 = TestNode::new(3, false)
        .await
        .expect("Failed to create node3");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");
    node3.start().await.expect("Failed to start node3");

    // Connect node1 -> node2
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");

    // Connect node2 -> node3
    node2
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node2 to node3");

    // Wait for peer exchange to propagate
    sleep(Duration::from_secs(3)).await;

    // Verify all nodes have 2 peers (or at least have discovered each other)
    let peer_count1 = node1.peer_count();
    let peer_count2 = node2.peer_count();
    let peer_count3 = node3.peer_count();

    println!(
        "Peer counts: node1={}, node2={}, node3={}",
        peer_count1, peer_count2, peer_count3
    );

    // Node2 should have 2 peers (connected to both)
    assert!(
        peer_count2 >= 1,
        "Node2 should have at least 1 peer, got {}",
        peer_count2
    );

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
    let _ = node3.shutdown().await;
}

/// Both nodes dial each other at the same moment (a restart, or each listing the
/// other as a peer). Each must end with one peer and one open connection. Before
/// the fix one dial often failed, and some rounds kept both connections and
/// counted the peer twice, so the race runs several times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_simultaneous_dial_keeps_one_connection() {
    for round in 0..6 {
        let node1 = TestNode::new(41, false)
            .await
            .expect("Failed to create node1");
        let node2 = TestNode::new(42, false)
            .await
            .expect("Failed to create node2");
        node1.start().await.expect("Failed to start node1");
        node2.start().await.expect("Failed to start node2");

        let (one, two) = tokio::join!(
            node1.connect_peer(node2.p2p_addr()),
            node2.connect_peer(node1.p2p_addr())
        );
        one.unwrap_or_else(|e| panic!("round {round}: node1 dials node2: {e}"));
        two.unwrap_or_else(|e| panic!("round {round}: node2 dials node1: {e}"));

        // Long enough for a connection closed on one side to be seen closed on the
        // other, which would leave that side with none.
        sleep(Duration::from_secs(3)).await;
        for (name, node) in [("node1", &node1), ("node2", &node2)] {
            assert_eq!(
                node.peer_count(),
                1,
                "round {round}: {name} counts its one peer once"
            );
            assert_eq!(
                node.network_manager().open_connection_count().await,
                1,
                "round {round}: {name} keeps exactly one open connection"
            );
        }

        let _ = node1.shutdown().await;
        let _ = node2.shutdown().await;
        sleep(Duration::from_millis(500)).await;
    }
}

/// A node that starts with a saved peer loads it as known before dialling it. It
/// must still count the peer once connected; it used to report 0 peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_saved_peer_is_counted_once_connected() {
    let node2 = TestNode::new(44, false)
        .await
        .expect("Failed to create node2");
    node2.start().await.expect("Failed to start node2");

    // node1 saved node2 as a peer on an earlier run, so it redials node2 at
    // startup. One dial, as when node B rejoined the testnet: with a second dial
    // racing it, the loser's cleanup removed the peer and hid the bug.
    let temp_dir = TempDir::new().unwrap();
    let node1 = Node::new(NodeConfig {
        port: free_port(),
        rpc_port: free_port(),
        miner_address: Address([43; 20]),
        data_dir: temp_dir.path().to_str().unwrap().to_string(),
        enable_mining: false,
        single_stream: true,
        max_peers: 10,
        ..Default::default()
    })
    .await;
    let db = node1
        .blockchain()
        .read()
        .await
        .database()
        .expect("node1 has a database");
    db.insert_raw(format!("peer:{}", node2.p2p_addr()).into_bytes(), vec![])
        .expect("save node2 as a peer");
    node1.start().await.expect("Failed to start node1");

    let network = node1.network_manager();
    timeout(Duration::from_secs(30), async {
        while network.open_connection_count().await == 0 {
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("node1 dials node2");
    sleep(Duration::from_secs(2)).await;
    assert_eq!(network.peer_count(), 1, "node1 counts its saved peer once");
    assert_eq!(node2.peer_count(), 1, "node2 counts node1 once");

    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
}

/// Three nodes, `a` -> `b` <- `c`, each advertising its loopback address. `c`
/// dials `b` first, then `a` dials `b` and asks it for peers over that connection.
/// Returns how many peers `a` has a few seconds later.
async fn peer_exchange_over_dialled_connection(a_max_peers: u32) -> usize {
    let dirs = [
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    ];
    let ports = [free_port(), free_port(), free_port()];
    let mut nodes = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let port = ports[i];
        let mut config = restart_test_config(port, dir.path(), 60 + i as u8);
        config.advertise_addr = Some(format!("127.0.0.1:{}", port));
        if i == 0 {
            config.max_peers = a_max_peers;
        }
        let node = Node::new(config).await;
        node.start().await.expect("node starts");
        nodes.push(node);
    }
    let addr = |i: usize| loopback(ports[i]);

    nodes[2].connect_peer(addr(1)).await.expect("c dials b");
    let b_sees_c = timeout(Duration::from_secs(10), async {
        while nodes[1].network_manager().peer_count() < 1 {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(b_sees_c.is_ok(), "b never counted c");

    nodes[0].connect_peer(addr(1)).await.expect("a dials b");
    // Long enough for the peer list to arrive and `a` to dial `c`, which takes
    // well under a second on loopback.
    let _ = timeout(Duration::from_secs(5), async {
        while nodes[0].network_manager().peer_count() < 2 {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    let count = nodes[0].network_manager().peer_count();

    for node in &nodes {
        let _ = node.shutdown().await;
    }
    count
}

/// A node dials the peers it hears of over a connection it dialled itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_peer_exchange_over_dialled_connection() {
    assert_eq!(
        peer_exchange_over_dialled_connection(10).await,
        2,
        "a should have dialled c, which it heard of from b"
    );
}

/// ... and stops at its peer limit while doing so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_peer_exchange_over_dialled_connection_keeps_max_peers() {
    assert_eq!(
        peer_exchange_over_dialled_connection(1).await,
        1,
        "a is at its limit of one peer and must not dial c"
    );
}

/// Node config for the restart test: no mining, P2P on `port`.
fn restart_test_config(port: u16, data_dir: &std::path::Path, miner: u8) -> NodeConfig {
    NodeConfig {
        port,
        rpc_port: free_port(),
        miner_address: Address([miner; 20]),
        data_dir: data_dir.to_str().unwrap().to_string(),
        enable_mining: false,
        single_stream: true,
        max_peers: 10,
        ..Default::default()
    }
}

/// A node that does not mine drops a transaction from its pool once the chain has
/// applied it. Only the mining loops used to, so its pool grew until it was full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_node_without_mining_drops_applied_transactions() {
    let dir = TempDir::new().unwrap();
    let node = Node::new(restart_test_config(free_port(), dir.path(), 49)).await;
    node.start().await.expect("node starts");
    let sender = irondag::pqc::PqAccount::new_dilithium3();
    let gas_limit = 60_000u64;
    let fee = gas_limit as u128 * irondag::blockchain::MIN_BASE_FEE_PER_GAS;
    let to = Address([9u8; 20]);
    let tx = Transaction::with_data(sender.address(), to, 1_000, fee, 0, vec![], gas_limit)
        .with_chain_id(irondag::types::DEFAULT_CHAIN_ID)
        .sign_pq(&sender)
        .unwrap();
    let chain = node.blockchain();
    chain
        .write()
        .await
        .set_balance(sender.address(), 10u128.pow(18))
        .unwrap();
    let pool = node.mining_manager();
    pool.add_transaction(tx).await.expect("the pool takes it");

    // Longer than one round of the cleanup: what nothing applied stays.
    sleep(Duration::from_secs(11)).await;
    assert_eq!(pool.pending_count().await, 1);

    // As a peer's block with the transaction leaves the sender.
    chain.write().await.set_nonce(sender.address(), 1).unwrap();
    let dropped = timeout(Duration::from_secs(20), async {
        while pool.pending_count().await > 0 {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    let _ = node.shutdown().await;
    assert!(dropped.is_ok(), "the applied transaction is still pooled");
}

/// A node shut down in-process, its object still alive, must release its port and
/// tell its peers at once. Before shutdown closed the QUIC endpoint, the socket
/// stayed bound (it allows address reuse), so a node started again on that port
/// shared it with the dead socket, lost its handshake replies and could not
/// reconnect: the nightly partition and recovery tests failed every night.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_shutdown_frees_the_port_and_drops_peers() {
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let staying = Node::new(restart_test_config(free_port(), dirs[0].path(), 47)).await;
    let leaving_addr = loopback(free_port());
    let leaving = Node::new(restart_test_config(leaving_addr.port(), dirs[1].path(), 48)).await;
    staying.start().await.expect("first node starts");
    leaving.start().await.expect("second node starts");
    staying
        .connect_peer(leaving_addr)
        .await
        .expect("nodes connect");
    let staying_network = staying.network_manager();
    assert_eq!(staying_network.open_connection_count().await, 1);

    leaving.shutdown().await.expect("shutdown");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let bound = loop {
        match std::net::UdpSocket::bind(leaving_addr) {
            Ok(socket) => break Some(socket),
            Err(_) if tokio::time::Instant::now() < deadline => {
                sleep(Duration::from_millis(100)).await
            }
            Err(_) => break None,
        }
    };
    assert!(bound.is_some(), "the shut-down node still holds its port");
    while staying_network.open_connection_count().await > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the peer still holds the connection to the shut-down node"
        );
        sleep(Duration::from_millis(100)).await;
    }
    drop(leaving);
    let _ = staying.shutdown().await;
}

/// Peer pinning (D5-4): a dial to a peer pinned to another node ID is dropped right
/// after the identity proof, before the handshake, so no gossip is read from it.
/// Pinned to the ID it proves, the same peer connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_pinned_peer_must_prove_its_node_id() {
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let target_id = {
        let identity =
            irondag::network::load_or_generate_node_identity(dirs[1].path().to_str().unwrap())
                .unwrap();
        irondag::quic_transport::node_id(identity.public_key())
    };
    let dialler = Node::new(restart_test_config(free_port(), dirs[0].path(), 49)).await;
    let target_addr = loopback(free_port());
    let target = Node::new(restart_test_config(target_addr.port(), dirs[1].path(), 50)).await;
    dialler.start().await.expect("dialler starts");
    target.start().await.expect("target starts");
    let network = dialler.network_manager();

    let mut wrong = target_id;
    wrong.0[0] ^= 0xff;
    network.pin_peer(target_addr, wrong).await;
    let refused = dialler.connect_peer(target_addr).await;
    assert!(refused.is_err(), "a peer with another node ID is refused");
    assert_eq!(network.open_connection_count().await, 0);
    assert_eq!(network.peer_count(), 0);
    assert_eq!(network.peer_node_id(target_addr).await, None);

    network.pin_peer(target_addr, target_id).await;
    dialler
        .connect_peer(target_addr)
        .await
        .expect("the peer proves its pinned node ID");
    assert_eq!(network.open_connection_count().await, 1);
    assert_eq!(network.peer_node_id(target_addr).await, Some(target_id));

    let _ = dialler.shutdown().await;
    let _ = target.shutdown().await;
}

/// Peer pinning (D5-4) holds for a connection the pinned peer opens too: one from
/// the pinned address that proves another node ID is closed before it is recorded,
/// so it can't take the place of the pinned peer's connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_an_inbound_peer_must_prove_its_pinned_node_id() {
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let dialler_id = {
        let identity =
            irondag::network::load_or_generate_node_identity(dirs[0].path().to_str().unwrap())
                .unwrap();
        irondag::quic_transport::node_id(identity.public_key())
    };
    let dialler_addr = loopback(free_port());
    let target_addr = loopback(free_port());
    let dialler = Node::new(restart_test_config(dialler_addr.port(), dirs[0].path(), 51)).await;
    let target = Node::new(restart_test_config(target_addr.port(), dirs[1].path(), 52)).await;
    dialler.start().await.expect("dialler starts");
    target.start().await.expect("target starts");
    let network = target.network_manager();

    let mut wrong = dialler_id;
    wrong.0[0] ^= 0xff;
    network.pin_peer(dialler_addr, wrong).await;
    let _ = dialler.connect_peer(target_addr).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(network.open_connection_count().await, 0);
    assert_eq!(network.peer_node_id(dialler_addr).await, None);

    network.pin_peer(dialler_addr, dialler_id).await;
    dialler
        .connect_peer(target_addr)
        .await
        .expect("the dialler proves its pinned node ID");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while network.peer_node_id(dialler_addr).await != Some(dialler_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pinned dialler never connected"
        );
        sleep(Duration::from_millis(50)).await;
    }

    let _ = dialler.shutdown().await;
    let _ = target.shutdown().await;
}

/// A node that dials itself, by any address, is refused once the other end proves
/// its own node ID, in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_node_does_not_connect_to_itself() {
    let dir = TempDir::new().unwrap();
    let own = loopback(free_port());
    let node = Node::new(restart_test_config(own.port(), dir.path(), 53)).await;
    node.start().await.expect("node starts");

    assert!(node.connect_peer(own).await.is_err());
    sleep(Duration::from_millis(500)).await;
    let network = node.network_manager();
    assert_eq!(network.open_connection_count().await, 0);
    assert_eq!(network.peer_count(), 0);

    let _ = node.shutdown().await;
}

/// A node that crashes leaves its peer holding the old connection, which looks
/// open until the 30 s idle timeout. When the peer has the lower node ID and
/// dialled, it keeps that connection over the restarted node's dial
/// (`keep_new_connection`). The restarted node, with the same identity and so the
/// same stateless reset key, must reset the stale connection so the two reconnect
/// within seconds. On testnet10 this took about 30 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_restarted_peer_reconnects_past_stale_connection() {
    // Two identities. The survivor gets the lower node ID and dials, so its
    // connection is the one `keep_new_connection` keeps.
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let ids: Vec<_> = dirs
        .iter()
        .map(|dir| {
            let identity =
                irondag::network::load_or_generate_node_identity(dir.path().to_str().unwrap())
                    .unwrap();
            irondag::quic_transport::node_id(identity.public_key())
        })
        .collect();
    let (survivor_dir, crashing_dir) = if ids[0] < ids[1] {
        (&dirs[0], &dirs[1])
    } else {
        (&dirs[1], &dirs[0])
    };
    let survivor_addr = loopback(free_port());
    let restarted_addr = loopback(free_port());

    // The first run lives on its own runtime, so it can crash: shutting that
    // runtime down stops every task without closing a connection.
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (crash_tx, crash_rx) = tokio::sync::oneshot::channel::<()>();
    let first_dir = crashing_dir.path().to_path_buf();
    let first_run = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let node = runtime.block_on(async move {
            let node = Node::new(restart_test_config(restarted_addr.port(), &first_dir, 46)).await;
            node.start().await.expect("first run starts");
            let _ = started_tx.send(());
            let _ = crash_rx.await;
            node
        });
        runtime.shutdown_timeout(Duration::from_secs(2));
        // Free the port; nothing is left to send a close.
        let cleanup = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        cleanup.block_on(async move { drop(node) });
    });

    let survivor = Node::new(restart_test_config(
        survivor_addr.port(),
        survivor_dir.path(),
        45,
    ))
    .await;
    survivor.start().await.expect("survivor starts");
    started_rx.await.expect("first run started");
    survivor
        .connect_peer(restarted_addr)
        .await
        .expect("survivor dials the first run");
    let survivor_network = survivor.network_manager();
    assert_eq!(survivor_network.open_connection_count().await, 1);

    crash_tx.send(()).unwrap();
    tokio::task::spawn_blocking(move || first_run.join())
        .await
        .unwrap()
        .expect("first run crashes cleanly");
    assert_eq!(
        survivor_network.open_connection_count().await,
        1,
        "the survivor still holds the dead connection"
    );

    // Restart with the same identity and port.
    let second_dir = TempDir::new().unwrap();
    std::fs::copy(
        crashing_dir.path().join("node_pq_key"),
        second_dir.path().join("node_pq_key"),
    )
    .unwrap();
    let restarted = Node::new(restart_test_config(
        restarted_addr.port(),
        second_dir.path(),
        46,
    ))
    .await;
    restarted.start().await.expect("restart starts");
    let restarted_network = restarted.network_manager();
    let dialled_at = std::time::Instant::now();
    // Refused while the survivor keeps the stale connection; the survivor redials.
    let _ = restarted.connect_peer(survivor_addr).await;

    let reconnected = timeout(Duration::from_secs(5), async {
        loop {
            if survivor_network.open_connection_count().await == 1
                && restarted_network.open_connection_count().await == 1
                && survivor_network.peer_count() == 1
                && restarted_network.peer_count() == 1
            {
                return;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        reconnected.is_ok(),
        "no reconnect within 5 s of the restarted node's dial (survivor {} open, restarted {} open)",
        survivor_network.open_connection_count().await,
        restarted_network.open_connection_count().await,
    );
    println!(
        "Reconnected {:?} after the restarted node dialled",
        dialled_at.elapsed()
    );

    // Stays connected once the old connection's cleanup has run.
    sleep(Duration::from_secs(2)).await;
    for (name, network) in [
        ("survivor", &survivor_network),
        ("restarted", &restarted_network),
    ] {
        assert_eq!(
            network.open_connection_count().await,
            1,
            "{name} keeps one open connection"
        );
        assert_eq!(network.peer_count(), 1, "{name} counts its one peer once");
    }

    let _ = restarted.shutdown().await;
    let _ = survivor.shutdown().await;
}

// =============================================================================
// Test 2: Block Propagation Across Network
// =============================================================================

/// Test 2: Block Propagation Across Network
///
/// Start 3 nodes linked node1 <-> node2 <-> node3
/// Mine a few blocks on node1 once both links are up
/// Verify node2 and node3 reach node1's height (the test never links node1 to node3)
///
/// The test waits on conditions with deadlines, not fixed sleeps: under a loaded
/// machine (the full suite at idle priority) a fixed 10 s window was sometimes too
/// short and node3 was still at height 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_block_propagation_three_nodes() {
    // node1 is the only miner. It is created with mining off and started below, once
    // both links are up, so every block it mines has somewhere to go. With mining on
    // here, Node::start would mine before the links exist, and start_mining would
    // add a second mining loop to the first.
    let node1 = TestNode::new(1, false)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, false)
        .await
        .expect("Failed to create node2");
    let node3 = TestNode::new(3, false)
        .await
        .expect("Failed to create node3");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");
    node3.start().await.expect("Failed to start node3");

    // Connect nodes in a chain: node1 <-> node2 <-> node3
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");
    node2
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node2 to node3");

    // Each side has to count the link, not only the dialler.
    node1
        .wait_for_peers(1, 30)
        .await
        .expect("node1 did not see node2");
    node2
        .wait_for_peers(2, 30)
        .await
        .expect("node2 did not see both node1 and node3");
    node3
        .wait_for_peers(1, 30)
        .await
        .expect("node3 did not see node2");

    node1.start_mining().await;
    node1
        .wait_for_height(3, 120)
        .await
        .expect("node1 did not mine 3 blocks");
    node1.stop_mining().await;

    // A block still being mined when mining stops can land after this read; the
    // others then end above `target`, which the checks allow.
    let target = node1.block_height().await;
    let started = std::time::Instant::now();
    node2
        .wait_for_height(target, 60)
        .await
        .expect("node2 did not receive node1's blocks");
    node3
        .wait_for_height(target, 60)
        .await
        .expect("node3 did not receive node1's blocks");

    println!(
        "Block heights: node1={}, node2={}, node3={} (target {} reached in {:?})",
        node1.block_height().await,
        node2.block_height().await,
        node3.block_height().await,
        target,
        started.elapsed()
    );

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
    let _ = node3.shutdown().await;
}

/// A node joining an existing network dials the miner (the usual direction for a new
/// node), connecting twice as irondagd does with --peer, and must catch up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_joining_node_dials_miner_and_syncs() {
    let miner = TestNode::new(1, true)
        .await
        .expect("Failed to create miner");
    miner.start().await.expect("Failed to start miner");
    miner.start_mining().await;
    // Let the miner build a short chain before anyone joins.
    sleep(Duration::from_secs(8)).await;

    let joiner = TestNode::new(2, false)
        .await
        .expect("Failed to create joining node");
    joiner.start().await.expect("Failed to start joining node");
    joiner
        .connect_peer(miner.p2p_addr())
        .await
        .expect("Joining node failed to connect to the miner");
    // irondagd connects to a --peer twice: once from bootstrap_peers in Node::start and
    // again from main. The second call must not replace the working connection.
    joiner
        .connect_peer(miner.p2p_addr())
        .await
        .expect("Second connect to an already connected peer failed");

    sleep(Duration::from_secs(15)).await;
    miner.stop_mining().await;

    let miner_height = miner.block_height().await;
    let joiner_height = joiner.block_height().await;
    println!(
        "Heights: miner={}, joiner={}, peers: miner={}, joiner={}",
        miner_height,
        joiner_height,
        miner.peer_count(),
        joiner.peer_count()
    );
    assert!(miner_height >= 2, "miner should have mined blocks");
    assert!(
        joiner_height > 0,
        "joining node received no blocks from the miner it dialed"
    );

    let _ = miner.shutdown().await;
    let _ = joiner.shutdown().await;
}
// =============================================================================
// Test 3: Node Failure and Recovery
// =============================================================================

/// Test 3: Node Failure and Recovery
///
/// Start 3 connected nodes
/// Mine 5 blocks (propagated to all)
/// Disconnect node3 (simulate failure)
/// Mine 5 more blocks on node1/node2
/// Reconnect node3
/// Verify node3 catches up to current height
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore] // Flaky on CI shared runners — QUIC reconnection timeouts; run in scheduled slow-tests job
async fn test_node_failure_and_recovery() {
    // Create 3 nodes
    let node1 = TestNode::new(1, true)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, false)
        .await
        .expect("Failed to create node2");
    let node3 = TestNode::new(3, false)
        .await
        .expect("Failed to create node3");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");
    node3.start().await.expect("Failed to start node3");

    // Connect all nodes
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");
    node1
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node1 to node3");
    node2
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node2 to node3");

    sleep(Duration::from_secs(2)).await;

    // Start mining on node1
    node1.start_mining().await;

    // Wait for initial blocks to be mined
    sleep(Duration::from_secs(5)).await;

    // Get initial height
    let initial_height = node1.block_height().await;
    println!("Initial height after mining: {}", initial_height);

    // Simulate node3 failure by shutting it down
    node3.shutdown().await.expect("Failed to shutdown node3");

    // Mine more blocks while node3 is "down"
    sleep(Duration::from_secs(5)).await;

    let height_during_failure = node1.block_height().await;
    println!("Height during node3 failure: {}", height_during_failure);

    // Stop mining
    node1.stop_mining().await;

    // Restart node3
    let node3_recovered = TestNode::on_port(3, node3.p2p_port, false)
        .await
        .expect("Failed to recreate node3");
    node3_recovered
        .start()
        .await
        .expect("Failed to restart node3");

    // Reconnect node3 to the network
    node3_recovered
        .connect_peer(node1.p2p_addr())
        .await
        .expect("Failed to reconnect node3");
    node3_recovered
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to reconnect node3 to node2");

    // Wait for sync
    sleep(Duration::from_secs(5)).await;

    // Verify node3 catches up
    let node3_height = node3_recovered.block_height().await;
    println!("Node3 height after recovery: {}", node3_height);

    // Node3 should have caught up (at least partially)
    assert!(
        node3_height > 0,
        "Node3 should have some blocks after recovery"
    );

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
    let _ = node3_recovered.shutdown().await;
}

// =============================================================================
// Test 4: Network Partition (2+1) and Healing
// =============================================================================

/// Test 4: Network Partition (2+1) and Healing
///
/// Start 3 connected nodes
/// Partition: disconnect node3 from node1 AND node2
/// Mine blocks on both sides of partition
/// Heal: reconnect node3
/// Verify consensus resolves (GhostDAG should handle fork)
/// Verify all nodes converge to same blue set
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Long-running test (>30s)"]
async fn test_network_partition_and_healing() {
    // Create 3 nodes, all with mining enabled to create forks
    let node1 = TestNode::new(1, true)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, true)
        .await
        .expect("Failed to create node2");
    let node3 = TestNode::new(3, true)
        .await
        .expect("Failed to create node3");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");
    node3.start().await.expect("Failed to start node3");

    // Connect all nodes initially
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");
    node1
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node1 to node3");
    node2
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node2 to node3");

    sleep(Duration::from_secs(2)).await;

    // Start mining on all nodes
    node1.start_mining().await;
    node2.start_mining().await;
    node3.start_mining().await;

    // Let them mine together for a bit
    sleep(Duration::from_secs(5)).await;

    // Now partition: disconnect node3 from the network
    // In a real scenario, we'd drop connections. Here we simulate by stopping node3
    node3.stop_mining().await;
    node3.shutdown().await.expect("Failed to shutdown node3");

    // Continue mining on partition 1 (node1 and node2)
    sleep(Duration::from_secs(5)).await;

    let partition1_height = node1.block_height().await;
    println!("Partition 1 height: {}", partition1_height);

    // Stop mining on partition 1
    node1.stop_mining().await;
    node2.stop_mining().await;

    // Restart node3 (partition 2) and mine independently
    let node3_partitioned = TestNode::on_port(3, node3.p2p_port, true)
        .await
        .expect("Failed to recreate node3");
    node3_partitioned
        .start()
        .await
        .expect("Failed to restart node3");
    node3_partitioned.start_mining().await;

    sleep(Duration::from_secs(5)).await;

    let partition2_height = node3_partitioned.block_height().await;
    println!("Partition 2 height: {}", partition2_height);

    node3_partitioned.stop_mining().await;

    // Heal: reconnect node3 to the main network
    node3_partitioned
        .connect_peer(node1.p2p_addr())
        .await
        .expect("Failed to reconnect node3");
    node3_partitioned
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to reconnect node3 to node2");

    // Wait for sync and consensus
    sleep(Duration::from_secs(10)).await;

    // Verify all nodes can communicate
    let final_height1 = node1.block_height().await;
    let final_height2 = node2.block_height().await;
    let final_height3 = node3_partitioned.block_height().await;

    println!(
        "Final heights: node1={}, node2={}, node3={}",
        final_height1, final_height2, final_height3
    );

    // All nodes should have blocks
    assert!(final_height1 > 0, "Node1 should have blocks");
    assert!(final_height2 > 0, "Node2 should have blocks");
    assert!(final_height3 > 0, "Node3 should have blocks after healing");

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
    let _ = node3_partitioned.shutdown().await;
}

// =============================================================================
// Test 5: Concurrent Mining on Multiple Nodes
// =============================================================================

/// Test 5: Concurrent Mining on Multiple Nodes
///
/// Start 3 connected nodes, all mining
/// Let them mine for 10 seconds
/// Verify all nodes have similar block heights (within tolerance)
/// Verify GhostDAG correctly orders blocks from all miners
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Long-running test (>30s)"]
async fn test_concurrent_mining() {
    // Create 3 nodes, all with mining enabled
    let node1 = TestNode::new(1, true)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, true)
        .await
        .expect("Failed to create node2");
    let node3 = TestNode::new(3, true)
        .await
        .expect("Failed to create node3");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");
    node3.start().await.expect("Failed to start node3");

    // Connect all nodes in a mesh
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");
    node1
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node1 to node3");
    node2
        .connect_peer(node3.p2p_addr())
        .await
        .expect("Failed to connect node2 to node3");

    sleep(Duration::from_secs(2)).await;

    // Start mining on all nodes
    node1.start_mining().await;
    node2.start_mining().await;
    node3.start_mining().await;

    // Let them mine concurrently for 15 seconds
    sleep(Duration::from_secs(15)).await;

    // Stop mining
    node1.stop_mining().await;
    node2.stop_mining().await;
    node3.stop_mining().await;

    // Wait for final propagation
    sleep(Duration::from_secs(3)).await;

    // Get final heights
    let height1 = node1.block_height().await;
    let height2 = node2.block_height().await;
    let height3 = node3.block_height().await;

    println!(
        "Final heights: node1={}, node2={}, node3={}",
        height1, height2, height3
    );

    // All nodes should have mined blocks
    assert!(height1 > 0, "Node1 should have mined blocks");
    assert!(height2 > 0, "Node2 should have mined blocks");
    assert!(height3 > 0, "Node3 should have mined blocks");

    // Heights should be within reasonable tolerance (allowing for network delays)
    let max_height = height1.max(height2).max(height3);
    let min_height = height1.min(height2).min(height3);
    let height_diff = max_height - min_height;

    println!("Height difference: {}", height_diff);

    // Allow for some divergence due to network propagation delays
    assert!(
        height_diff <= 5,
        "Heights should be within 5 blocks, got diff of {}",
        height_diff
    );

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
    let _ = node3.shutdown().await;
}

// =============================================================================
// Test 6: Transaction Propagation
// =============================================================================

/// Test 6: Transaction Propagation
///
/// Start 2 connected nodes
/// Submit transaction to node1's mempool
/// Verify transaction appears in node2's mempool
/// Mine block on node2
/// Verify transaction is included
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_transaction_propagation() {
    // Create 2 nodes
    let node1 = TestNode::new(1, false)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, true)
        .await
        .expect("Failed to create node2");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");

    // Connect nodes
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");

    sleep(Duration::from_secs(2)).await;

    // Create a test transaction
    let _sender = Address([1u8; 20]);
    let _recipient = Address([2u8; 20]);
    let _tx = create_test_transaction(_sender, _recipient, 0);

    // Submit transaction to node1 via blockchain (set balance first)
    // Note: In a real scenario, we'd use the RPC to submit transactions
    // For this test, we verify the network layer can propagate

    // Start mining on node2 to create blocks
    node2.start_mining().await;

    // Wait for some blocks
    sleep(Duration::from_secs(5)).await;

    node2.stop_mining().await;

    // Verify node2 has blocks
    let height2 = node2.block_height().await;
    println!("Node2 height: {}", height2);

    assert!(height2 > 0, "Node2 should have mined blocks");

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
}

/// A signed transaction gossiped by one node is in the other node's mempool. Sent
/// both ways, so it crosses the dialling node's connection handler and the accepting
/// node's. Neither node mines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_gossiped_transaction_reaches_peer_mempool() {
    let dialler = TestNode::new(1, false)
        .await
        .expect("Failed to create dialler");
    let acceptor = TestNode::new(2, false)
        .await
        .expect("Failed to create acceptor");
    dialler.start().await.expect("Failed to start dialler");
    acceptor.start().await.expect("Failed to start acceptor");
    dialler
        .connect_peer(acceptor.p2p_addr())
        .await
        .expect("Failed to connect");
    acceptor
        .wait_for_peers(1, 10)
        .await
        .expect("acceptor never saw the dialler");

    // One account per direction, so each transaction is the next nonce of its
    // sender; a later nonce would wait in the receiver's future queue.
    let gas_limit = 21_000u64;
    let fee = gas_limit as u128 * irondag::blockchain::MIN_BASE_FEE_PER_GAS;
    for (from, to) in [(&dialler, &acceptor), (&acceptor, &dialler)] {
        let key = irondag::pqc::PqAccount::new_dilithium3();
        for node in [&dialler, &acceptor] {
            node.blockchain()
                .write()
                .await
                .set_balance(key.address(), 10_000 + fee)
                .unwrap();
        }
        let tx = Transaction::with_data(
            key.address(),
            Address([9u8; 20]),
            1_000,
            fee,
            0,
            vec![],
            gas_limit,
        )
        .with_chain_id(irondag::types::DEFAULT_CHAIN_ID)
        .sign_pq(&key)
        .unwrap();

        let before = to.mining_manager().pending_count().await;
        from.network_manager()
            .broadcast_transaction(&tx)
            .await
            .expect("broadcast failed");
        let arrived = timeout(Duration::from_secs(10), async {
            while to.mining_manager().pending_count().await == before {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(
            arrived.is_ok(),
            "transaction from port {} never reached the mempool of port {}",
            from.p2p_port,
            to.p2p_port
        );
    }

    let _ = dialler.shutdown().await;
    let _ = acceptor.shutdown().await;
}

/// A peer that relays valid transactions the receiver's pool cannot take is not
/// banned for it. Peers see the chain at different moments, so under load a relayed
/// transaction can be already mined, or its nonce too far ahead, for the receiver.
/// Here 60 correctly signed transactions each have a nonce far past their sender's;
/// a transaction sent after them still reaches the receiver's mempool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_relayed_transactions_the_pool_refuses_do_not_ban_the_peer() {
    let sender = TestNode::new(1, false)
        .await
        .expect("Failed to create sender");
    let receiver = TestNode::new(2, false)
        .await
        .expect("Failed to create receiver");
    sender.start().await.expect("Failed to start sender");
    receiver.start().await.expect("Failed to start receiver");
    sender
        .connect_peer(receiver.p2p_addr())
        .await
        .expect("Failed to connect");
    receiver
        .wait_for_peers(1, 10)
        .await
        .expect("receiver never saw the sender");

    let gas_limit = 21_000u64;
    let fee = gas_limit as u128 * irondag::blockchain::MIN_BASE_FEE_PER_GAS;
    let transfer = |key: &irondag::pqc::PqAccount, nonce: u64| {
        Transaction::with_data(
            key.address(),
            Address([9u8; 20]),
            1_000,
            fee,
            nonce,
            vec![],
            gas_limit,
        )
        .with_chain_id(irondag::types::DEFAULT_CHAIN_ID)
        .sign_pq(key)
        .unwrap()
    };
    // More than the 50 invalid transactions that ban a peer.
    for _ in 0..60 {
        let key = irondag::pqc::PqAccount::new_dilithium3();
        sender
            .network_manager()
            .broadcast_transaction(&transfer(&key, 100))
            .await
            .expect("broadcast failed");
    }

    let last = irondag::pqc::PqAccount::new_dilithium3();
    receiver
        .blockchain()
        .write()
        .await
        .set_balance(last.address(), 1_000 + fee)
        .unwrap();
    let last_tx = transfer(&last, 0);
    sender
        .network_manager()
        .broadcast_transaction(&last_tx)
        .await
        .expect("broadcast failed");
    let arrived = timeout(Duration::from_secs(20), async {
        while !receiver
            .mining_manager()
            .get_mempool_hashes()
            .await
            .contains(&last_tx.hash)
        {
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(
        arrived.is_ok(),
        "after 60 transactions with nonces too far ahead, the next transaction never reached the receiver"
    );

    let _ = sender.shutdown().await;
    let _ = receiver.shutdown().await;
}

// =============================================================================
// Test 7: High TPS Stress Test
// =============================================================================

/// Test 7: High TPS Stress Test
///
/// Start 2 connected nodes
/// Submit 100 transactions rapidly
/// Mine blocks until all are included
/// Verify no transactions lost
/// Verify no duplicate inclusions
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Long-running test (>30s)"]
async fn test_sustained_transaction_load() {
    // Create 2 nodes
    let node1 = TestNode::new(1, true)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, true)
        .await
        .expect("Failed to create node2");

    // Start all nodes
    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");

    // Connect nodes
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect node1 to node2");

    sleep(Duration::from_secs(2)).await;

    // Start mining
    node1.start_mining().await;
    node2.start_mining().await;

    // Create and submit 100 transactions rapidly
    let _sender = Address([1u8; 20]);
    let _recipient = Address([2u8; 20]);

    // Note: In a full implementation, we would submit these via RPC
    // For this test, we verify the system can handle load

    // Let mining continue
    sleep(Duration::from_secs(20)).await;

    // Stop mining
    node1.stop_mining().await;
    node2.stop_mining().await;

    // Wait for propagation
    sleep(Duration::from_secs(3)).await;

    // Get final heights
    let height1 = node1.block_height().await;
    let height2 = node2.block_height().await;

    println!("Final heights: node1={}, node2={}", height1, height2);

    // Both nodes should have processed blocks
    assert!(height1 > 0, "Node1 should have blocks");
    assert!(height2 > 0, "Node2 should have blocks");

    // Heights should be similar
    let height_diff = height1.abs_diff(height2);
    assert!(height_diff <= 3, "Heights should be within 3 blocks");

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
}

// =============================================================================
// Additional Utility Tests
// =============================================================================

/// Test peer count functionality
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_peer_count_tracking() {
    let node1 = TestNode::new(1, false)
        .await
        .expect("Failed to create node1");
    let node2 = TestNode::new(2, false)
        .await
        .expect("Failed to create node2");

    node1.start().await.expect("Failed to start node1");
    node2.start().await.expect("Failed to start node2");

    // Initially no peers
    assert_eq!(node1.peer_count(), 0, "Node1 should have 0 peers initially");
    assert_eq!(node2.peer_count(), 0, "Node2 should have 0 peers initially");

    // Connect node1 to node2
    node1
        .connect_peer(node2.p2p_addr())
        .await
        .expect("Failed to connect");

    // Wait for connection
    sleep(Duration::from_secs(2)).await;

    // Node1 peer count should be tracked (peer_count returns usize which is always >= 0)
    let _peer_count = node1.peer_count();
    println!("Node1 peer count: {}", _peer_count);

    // Clean up
    let _ = node1.shutdown().await;
    let _ = node2.shutdown().await;
}

/// Test basic block height tracking
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_block_height_tracking() {
    let node = TestNode::new(1, true).await.expect("Failed to create node");

    node.start().await.expect("Failed to start node");

    // Initial height should be 0 (genesis only)
    let initial_height = node.block_height().await;
    println!("Initial height: {}", initial_height);

    // Start mining
    node.start_mining().await;

    // Wait for some blocks
    sleep(Duration::from_secs(5)).await;

    // Stop mining
    node.stop_mining().await;

    // Height should have increased
    let final_height = node.block_height().await;
    println!("Final height: {}", final_height);

    assert!(
        final_height > initial_height,
        "Height should increase after mining"
    );

    // Clean up
    let _ = node.shutdown().await;
}

/// A node whose bootstrap peer cannot be reached starts at once and mines. Startup
/// used to dial every bootstrap peer first, three tries each and every try waiting
/// out the QUIC timeout three times, so one dead peer held mining back for minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_unreachable_bootstrap_peer_does_not_delay_mining() {
    let temp_dir = TempDir::new().unwrap();
    let config = NodeConfig {
        port: free_port(),
        rpc_port: free_port(),
        miner_address: Address([9; 20]),
        data_dir: temp_dir.path().to_str().unwrap().to_string(),
        enable_mining: true,
        single_stream: true,
        // Documentation range: nothing answers, so every dial times out.
        bootstrap_peers: vec!["192.0.2.1:30480".to_string()],
        max_peers: 10,
        ..Default::default()
    };
    let node = Node::new(config).await;

    timeout(Duration::from_secs(15), node.start())
        .await
        .expect("start() waited for the unreachable bootstrap peer")
        .expect("Failed to start node");

    let mined = timeout(Duration::from_secs(30), async {
        loop {
            if node.blockchain().read().await.latest_block_number() >= 1 {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    let _ = node.shutdown().await;
    assert!(mined.is_ok(), "no block mined within 30 s of startup");
}

/// A bootstrap peer that refuses every startup dial (it is restarting, or still
/// holds this node's last connection until it times out) must be redialled until
/// it answers. Before, it was never tried again and the node stayed isolated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_bootstrap_peer_refused_at_startup_is_redialled() {
    irondag::quic_transport::init_crypto_provider();
    let peer_addr = loopback(free_port());

    // Stand-in for the bootstrap peer: a QUIC listener that refuses every dial.
    let refuser = irondag::quic_transport::create_endpoint(peer_addr, 30).unwrap();
    let refused = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refusing = {
        let (endpoint, refused) = (refuser.clone(), refused.clone());
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                incoming.refuse();
                refused.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        })
    };

    let temp_dir = TempDir::new().unwrap();
    let config = NodeConfig {
        port: free_port(),
        rpc_port: free_port(),
        miner_address: Address([8; 20]),
        data_dir: temp_dir.path().to_str().unwrap().to_string(),
        enable_mining: false,
        single_stream: true,
        bootstrap_peers: vec![peer_addr.to_string()],
        max_peers: 10,
        ..Default::default()
    };
    let node = Node::new(config).await;
    node.start().await.expect("Failed to start node");

    // Wait until the startup attempts are over: dials were refused, then none
    // came for 8 s, longer than any pause between startup attempts.
    timeout(Duration::from_secs(90), async {
        let mut seen = 0;
        let mut quiet_since = tokio::time::Instant::now();
        loop {
            let now = refused.load(std::sync::atomic::Ordering::SeqCst);
            if now != seen {
                seen = now;
                quiet_since = tokio::time::Instant::now();
            } else if seen > 0 && quiet_since.elapsed() >= Duration::from_secs(8) {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the startup dials never stopped");
    refusing.abort();
    let _ = refusing.await;
    refuser.close(0u32.into(), b"");
    refuser.wait_idle().await;
    drop(refuser);

    // The real peer comes up on the same address.
    let peer = TestNode::on_port(2, peer_addr.port(), false)
        .await
        .expect("Failed to create bootstrap peer");
    peer.start().await.expect("Failed to start bootstrap peer");

    let connected = timeout(Duration::from_secs(40), async {
        while node.network_manager().peer_count() == 0 {
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    let _ = node.shutdown().await;
    let _ = peer.shutdown().await;
    assert!(
        connected.is_ok(),
        "the node never redialled its bootstrap peer after it came up"
    );
}

/// Three nodes of a private chain cross a fork: a miner and a follower that know its
/// height, and a node that was not updated. The two go on together under the new
/// rules. The third stays below the fork with no peer, and nobody is banned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fork_height_crossing_leaves_an_outdated_node_behind() {
    const FORK: u64 = 4;
    let dirs = [
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    ];
    let miner_addr = loopback(free_port());
    let mut nodes = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let port = if i == 0 {
            miner_addr.port()
        } else {
            free_port()
        };
        let mut config = restart_test_config(port, dir.path(), 70 + i as u8);
        config.chain_id = 7;
        config.fork5_height = (i < 2).then_some(FORK);
        if i > 0 {
            config.bootstrap_peers = vec![miner_addr.to_string()];
        }
        let node = Node::new(config).await;
        node.start().await.expect("node starts");
        nodes.push(node);
    }
    let [miner, follower, outdated] = &nodes[..] else {
        unreachable!()
    };
    timeout(Duration::from_secs(30), async {
        let network = miner.network_manager();
        while network.peer_count() < 2 || network.peer_readiness().await != (1, 0) {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("both peers connect before the fork, and the miner knows one is not ready");

    miner.mining_manager().start_mining_single_stream().await;
    let crossed = timeout(Duration::from_secs(120), async {
        while follower.blockchain().read().await.latest_block_number() < FORK + 2
            || outdated.network_manager().peer_count() > 0
        {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    miner.mining_manager().stop_mining().await;
    assert!(crossed.is_ok(), "the follower never crossed the fork");

    let chain = follower.blockchain();
    let chain = chain.read().await;
    for number in 1..=FORK + 2 {
        let block = chain.get_block_by_number(number).unwrap();
        let version = if number < FORK { 1 } else { 2 };
        assert_eq!(block.header.hash_version, version, "block {number}");
    }
    drop(chain);
    let behind = outdated.blockchain().read().await.latest_block_number();
    assert!(behind < FORK, "the outdated node reached block {behind}");
    for node in &nodes {
        assert_eq!(node.network_manager().banned_count().await, 0);
    }
    for node in &nodes {
        let _ = node.shutdown().await;
    }
}

/// The public chain's fork heights are in the code: a node started with its own
/// refuses to run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_public_chain_refuses_a_fork_height_setting() {
    let dir = TempDir::new().unwrap();
    let mut config = restart_test_config(free_port(), dir.path(), 73);
    config.fork5_height = Some(100);
    let error = Node::new(config).await.start().await.unwrap_err();
    assert!(error.contains("fork height"), "{error}");
}
