//! Tests over the whole JSON-RPC surface (roadmap 3.3).
//!
//! The method list is read from the dispatch table in `src/rpc.rs`, so a method
//! added there is covered here without editing this file.

use irondag::blockchain::Blockchain;
use irondag::rpc::{JsonRpcRequest, JsonRpcResponse, RpcServer, RPC_UNAUTHORIZED};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// Methods that answer without an API key when the node has one. Anything added
/// to `is_public_method` must be added here too, on purpose.
const PUBLIC_METHODS: &[&str] = &[
    "eth_blockNumber",
    "net_version",
    "net_peerCount",
    "eth_chainId",
    "web3_clientVersion",
    "eth_syncing",
    "eth_getBlockByNumber",
    "eth_getBlockByHash",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
    "eth_getBalance",
    "eth_getTransactionCount",
    "irondag_getDagStats",
    "irondag_getTps",
    "irondag_getBlocksByStream",
    "irondag_getStreamCounts",
    "irondag_getNetworkHealth",
    "irondag_getAddressTransactions",
];

/// Writes a snapshot file under the working directory when it succeeds, so the
/// malformed-input sweep leaves it out.
const WRITES_FILES: &[&str] = &["irondag_createSnapshot"];

/// A floor that shows the dispatch table was parsed, not a target: the table has
/// 56 methods.
const MIN_METHODS: usize = 50;

/// Every method name in the dispatch table of `RpcServer::handle_request`.
fn dispatched_methods() -> BTreeSet<String> {
    let source = include_str!("../src/rpc.rs");
    let start = source
        .find("let result = match request.method.as_str() {")
        .expect("dispatch table not found in src/rpc.rs");
    let table = &source[start..];
    let end = table
        .find("\n            _ => Err(JsonRpcError {")
        .expect("end of the dispatch table not found");

    let mut methods = BTreeSet::new();
    for line in table[..end].lines() {
        let line = line.trim_start();
        if !(line.starts_with('"') || line.starts_with("| \"")) {
            continue;
        }
        for token in line.split('"').skip(1).step_by(2) {
            let is_method_name =
                token.contains('_') && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if is_method_name {
                methods.insert(token.to_string());
            }
        }
    }
    methods
}

fn request(method: &str, params: Option<Value>) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params,
        id: Some(json!(7)),
    }
}

fn is_unauthorized(response: &JsonRpcResponse) -> bool {
    response
        .error
        .as_ref()
        .is_some_and(|e| e.code == RPC_UNAUTHORIZED && e.message.starts_with("Unauthorized"))
}

#[test]
fn test_the_dispatch_table_is_read() {
    let methods = dispatched_methods();
    assert!(
        methods.len() > MIN_METHODS,
        "only {} methods found",
        methods.len()
    );
    for known in [
        "eth_getBalance",
        "eth_sendRawTransaction",
        "irondag_getDagStats",
        "irondag_faucet",
        "irondag_restoreSnapshot",
    ] {
        assert!(methods.contains(known), "{known} missing");
    }
    for public in PUBLIC_METHODS {
        assert!(
            methods.contains(*public),
            "public method {public} is not dispatched"
        );
    }
}

/// With an API key set, the public read methods answer without it and every other
/// method refuses a missing or wrong key before it runs. Multi-threaded like the
/// node: some methods use `block_in_place`, which a single-threaded runtime refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_every_non_public_method_needs_the_api_key() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let server = RpcServer::with_auth(blockchain, "surface-test-key".to_string());
    let address = json!(["0x0000000000000000000000000000000000000001", "latest"]);

    let mut checked = 0;
    for method in dispatched_methods() {
        if WRITES_FILES.contains(&method.as_str()) {
            // Still checked for the key; it never runs without one.
            let response = server
                .handle_request(request(&method, Some(json!({}))), None, None)
                .await;
            assert!(is_unauthorized(&response), "{method} ran without the key");
            continue;
        }
        let public = PUBLIC_METHODS.contains(&method.as_str());
        for key in [None, Some("wrong-key")] {
            let response = server
                .handle_request(request(&method, Some(address.clone())), key, None)
                .await;
            if public {
                assert!(
                    !is_unauthorized(&response),
                    "public {method} asked for the key"
                );
            } else {
                assert!(
                    is_unauthorized(&response),
                    "{method} ran with key {key:?}: {:?}",
                    response.error
                );
                assert!(response.result.is_none(), "{method} returned a result");
            }
        }
        let response = server
            .handle_request(
                request(&method, Some(address.clone())),
                Some("surface-test-key"),
                None,
            )
            .await;
        assert!(
            !is_unauthorized(&response),
            "{method} refused the right key: {:?}",
            response.error
        );
        checked += 1;
    }
    assert!(checked > MIN_METHODS);
}

/// Inputs a client could send to any method: missing, empty, wrong types,
/// out-of-range numbers, bad hex, deep nesting and a large string.
fn malformed_params() -> Vec<Option<Value>> {
    vec![
        None,
        Some(Value::Null),
        Some(json!([])),
        Some(json!({})),
        Some(json!([null])),
        Some(json!([{}])),
        Some(json!(["0xzz"])),
        Some(json!(["0x"])),
        Some(json!([-1])),
        Some(json!([u64::MAX])),
        Some(json!([1e308])),
        Some(json!([true, false, "latest", "pending", "earliest"])),
        Some(json!([format!("0x{}", "f".repeat(80))])),
        Some(json!([
            "0x0000000000000000000000000000000000000001",
            "0xffffffffffffffffffff"
        ])),
        Some(json!([{
            "from": "0x0",
            "to": null,
            "value": "-1",
            "data": "0xzz",
            "gas": "0xffffffffffffffffffffffff",
            "nonce": u64::MAX,
        }])),
        Some(json!([[[[[[[[[[[]]]]]]]]]]])),
        Some(json!(["a".repeat(100_000)])),
        Some(json!({"address": 1, "id": [], "limit": u64::MAX, "depth": u64::MAX})),
    ]
}

/// No method panics, hangs or breaks the JSON-RPC envelope on malformed params.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_no_method_panics_or_hangs_on_malformed_params() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let server = Arc::new(RpcServer::without_auth(blockchain));

    let mut failures = Vec::new();
    let mut calls = 0;
    for method in dispatched_methods() {
        if WRITES_FILES.contains(&method.as_str()) {
            continue;
        }
        for params in malformed_params() {
            calls += 1;
            let shown = params
                .as_ref()
                .map(|p| p.to_string().chars().take(60).collect::<String>());
            let server = Arc::clone(&server);
            let call = tokio::spawn({
                let method = method.clone();
                async move {
                    server
                        .handle_request(request(&method, params), None, None)
                        .await
                }
            });
            match tokio::time::timeout(Duration::from_secs(10), call).await {
                Err(_) => failures.push(format!("{method} {shown:?}: no answer in 10 s")),
                Ok(Err(join)) if join.is_panic() => {
                    failures.push(format!("{method} {shown:?}: panicked"))
                }
                Ok(Err(join)) => failures.push(format!("{method} {shown:?}: {join}")),
                Ok(Ok(response)) => {
                    if response.jsonrpc != "2.0"
                        || response.id != Some(json!(7))
                        || response.result.is_some() == response.error.is_some()
                    {
                        failures.push(format!("{method} {shown:?}: bad envelope {response:?}"));
                    }
                }
            }
        }
    }
    // The same floor: each method but the ones that write files gets every input.
    let expected = (MIN_METHODS - WRITES_FILES.len()) * malformed_params().len();
    assert!(calls >= expected, "only {calls} calls made");
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
