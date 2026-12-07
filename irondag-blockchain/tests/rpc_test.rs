//! RPC endpoint tests

use irondag::blockchain::Blockchain;
use irondag::rpc::{JsonRpcRequest, RpcServer};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Test all RPC methods
#[tokio::test]
async fn test_all_rpc_methods() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain);

    let make_request = |method: &str, params: Option<serde_json::Value>| JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params,
        id: Some(json!(1)),
    };

    let response = rpc_server
        .handle_request(make_request("eth_blockNumber", Some(json!([]))), None, None)
        .await;
    assert!(response.error.is_none(), "eth_blockNumber failed");

    let response = rpc_server
        .handle_request(make_request("net_version", Some(json!([]))), None, None)
        .await;
    assert_eq!(response.result, Some(json!("11567")));

    let response = rpc_server
        .handle_request(make_request("eth_chainId", Some(json!([]))), None, None)
        .await;
    assert_eq!(response.result, Some(json!("0x2d2f")));

    let response = rpc_server
        .handle_request(make_request("net_peerCount", Some(json!([]))), None, None)
        .await;
    assert_eq!(response.result, Some(json!("0x0")));

    let response = rpc_server
        .handle_request(make_request("eth_syncing", Some(json!([]))), None, None)
        .await;
    assert_eq!(response.result, Some(json!(false)));
}

/// The node never handles account keys: every key method is refused with a
/// pointer to client-side signing, whatever params are sent.
#[tokio::test]
async fn test_key_rpcs_are_refused() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain);

    for method in [
        "irondag_generatePqAccount",
        "irondag_exportPqKey",
        "irondag_importPqKey",
        "irondag_createPqTransaction",
    ] {
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: method.to_string(),
            params: Some(json!(["0x0000000000000000000000000000000000000001", "pw"])),
            id: Some(json!(1)),
        };
        let response = rpc_server.handle_request(request, None, None).await;
        assert!(response.result.is_none(), "{} returned a result", method);
        let error = response.error.expect("key method must return an error");
        assert_eq!(error.code, -32601, "{}", method);
        assert!(
            error.message.contains("irondag_sendRawTransaction"),
            "{}: {}",
            method,
            error.message
        );
    }
}

/// Switched off after the old-module audit: the state proof check accepted any
/// well-formed proof against a root the caller chose, and recurring transactions
/// took any `from` address without its signature. Both are refused as unavailable,
/// whatever params are sent.
#[tokio::test]
async fn test_audit_switched_off_rpcs_are_refused() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain);
    let address = "0x0000000000000000000000000000000000000001";

    for (method, params) in [
        ("irondag_verifyStateProof", json!([address, "0x1", "0x00"])),
        (
            "irondag_createRecurringTransaction",
            json!({"from": address, "to": address, "value": "0x1", "interval": 10}),
        ),
        ("irondag_cancelRecurringTransaction", json!({"id": "0x01"})),
    ] {
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: method.to_string(),
            params: Some(params),
            id: Some(json!(1)),
        };
        let response = rpc_server.handle_request(request, None, None).await;
        assert!(response.result.is_none(), "{} returned a result", method);
        let error = response
            .error
            .expect("switched-off method must return an error");
        assert_eq!(error.code, -32601, "{}: {}", method, error.message);
    }
}
