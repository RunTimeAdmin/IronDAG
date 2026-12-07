//! `--genesis-hash` (SEC-17): a node refuses to start on any genesis but the
//! pinned one, whether it builds genesis now or finds one in its data dir.

use irondag::node::{Node, NodeConfig};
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
    let first_dir = TempDir::new().unwrap();
    let first = Node::new(config(&first_dir, 52501, None)).await;
    first.start().await.expect("starts without a pin");
    let genesis = genesis_of(&first).await.expect("genesis built");
    let _ = first.shutdown().await;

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
    drop(first);
    let restarted = Node::new(config(&first_dir, 52531, Some(wrong_pin))).await;
    let err = restarted
        .start()
        .await
        .expect_err("refuses a stored chain with another genesis");
    assert!(err.contains("--genesis-hash"), "{}", err);
}
