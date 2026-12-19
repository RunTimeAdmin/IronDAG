//! A node whose JSON-RPC port is taken does not start. It used to move to one of the
//! next ten ports, and clients of the configured port reached whatever held it.

use irondag::node::{Node, NodeConfig};
use irondag::types::Address;
use tempfile::TempDir;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_taken_rpc_port_stops_the_node() {
    let rpc_port = 53551;
    let _held = std::net::TcpListener::bind(("127.0.0.1", rpc_port)).unwrap();
    let dir = TempDir::new().unwrap();
    let node = Node::new(NodeConfig {
        port: 52551,
        rpc_port,
        http_api_port: 54551,
        miner_address: Address([45; 20]),
        data_dir: dir.path().to_str().unwrap().to_string(),
        enable_mining: false,
        single_stream: true,
        ..Default::default()
    })
    .await;

    let err = node.start().await.expect_err("refuses to start");
    assert!(err.contains(&format!(":{}", rpc_port)), "{}", err);
    let log = std::fs::read_to_string(dir.path().join("node.err")).unwrap();
    assert!(log.contains("Cannot listen for JSON-RPC"), "{}", log);
}
