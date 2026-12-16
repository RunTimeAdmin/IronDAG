//! `--genesis-hash` (SEC-17): a node refuses to start on any genesis but the
//! pinned one, whether it builds genesis now or finds one in its data dir. Nor
//! does it start on an empty chain when it cannot open its data dir.

use irondag::node::{Node, NodeConfig};
use irondag::storage::Database;
use irondag::types::{Address, Hash};
use tempfile::TempDir;

fn config(dir: &TempDir, port: u16, genesis_hash: Option<Hash>) -> NodeConfig {
    NodeConfig {
        port,
        rpc_port: port + 1000,
        http_api_port: port + 2000,
        miner_address: Address([45; 20]),
        data_dir: dir.path().to_str().unwrap().to_string(),
        enable_mining: false,
        single_stream: true,
        genesis_hash,
        ..Default::default()
    }
}

async fn genesis_of(node: &Node) -> Option<Hash> {
    node.blockchain().read().await.genesis_hash()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_genesis_hash_pin() {
    // No pin: any genesis is accepted.
    // It runs in a runtime of its own, whose end stops the tasks that keep its
    // database open, so the restart below can open it.
    let first_run = tokio::task::spawn_blocking(|| {
        let dir = TempDir::new().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let genesis = runtime.block_on(async {
            let node = Node::new(config(&dir, 52501, None)).await;
            node.start().await.expect("starts without a pin");
            let genesis = genesis_of(&node).await.expect("genesis built");
            let _ = node.shutdown().await;
            genesis
        });
        (dir, genesis)
    });
    let (first_dir, genesis) = first_run.await.unwrap();

    // A new data dir with the right pin starts and builds that genesis.
    let right_dir = TempDir::new().unwrap();
    let right = Node::new(config(&right_dir, 52511, Some(genesis))).await;
    right.start().await.expect("starts with the right pin");
    assert_eq!(genesis_of(&right).await, Some(genesis));
    let _ = right.shutdown().await;

    // A new data dir with another pin refuses to start and writes no genesis.
    let wrong_pin = Hash([9; 32]);
    let wrong_dir = TempDir::new().unwrap();
    let wrong = Node::new(config(&wrong_dir, 52521, Some(wrong_pin))).await;
    let err = wrong.start().await.expect_err("refuses another genesis");
    assert!(err.contains("--genesis-hash"), "{}", err);
    assert_eq!(genesis_of(&wrong).await, None);

    // A restart on a stored chain checks the stored genesis.
    let restarted = Node::new(config(&first_dir, 52531, Some(wrong_pin))).await;
    let err = restarted
        .start()
        .await
        .expect_err("refuses a stored chain with another genesis");
    assert!(err.contains("--genesis-hash"), "{}", err);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_unreadable_data_dir_stops_the_node() {
    let dir = TempDir::new().unwrap();
    {
        let db = Database::open(dir.path()).unwrap();
        let newer_format = u32::MAX - 1;
        db.insert_raw(
            b"__storage_format__".to_vec(),
            newer_format.to_le_bytes().to_vec(),
        )
        .unwrap();
        db.flush().unwrap();
    }

    let node = Node::new(config(&dir, 52541, None)).await;
    let err = node.start().await.expect_err("refuses to start");
    assert!(err.contains("storage format"), "{}", err);
}
