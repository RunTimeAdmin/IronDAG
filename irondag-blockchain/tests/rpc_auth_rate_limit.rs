//! RPC authentication and rate limiting tests

use irondag::blockchain::Blockchain;
use irondag::rpc::rate_limit::PerIpRateLimiter;
use irondag::rpc::{JsonRpcRequest, RpcServer};
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

fn make_request(method: &str, params: Option<serde_json::Value>) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params,
        id: Some(json!(1)),
    }
}

// --- Authentication tests ---

#[tokio::test]
async fn test_rpc_auth_no_key_rejected() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::with_auth(blockchain, "secret-key".to_string());

    // irondag_getNodeStatus is not a public method, so it requires auth
    let req = make_request("irondag_getNodeStatus", Some(json!([])));
    let response = rpc_server.handle_request(req, None, None).await;

    assert!(
        response.error.is_some(),
        "Expected auth rejection when no key provided"
    );
    let err = response.error.unwrap();
    assert!(err.message.contains("Unauthorized") || err.message.contains("API key"));
}

#[tokio::test]
async fn test_rpc_auth_wrong_key_rejected() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::with_auth(blockchain, "correct-key".to_string());

    // irondag_getNodeStatus requires auth
    let req = make_request("irondag_getNodeStatus", Some(json!([])));
    let response = rpc_server
        .handle_request(req, Some("wrong-key"), None)
        .await;

    assert!(
        response.error.is_some(),
        "Expected auth rejection for wrong key"
    );
}

#[tokio::test]
async fn test_rpc_auth_correct_key_accepted() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let api_key = "my-secret-key-123";
    let rpc_server = RpcServer::with_auth(blockchain, api_key.to_string());

    // irondag_getNodeStatus requires auth
    let req = make_request("irondag_getNodeStatus", Some(json!([])));
    let response = rpc_server.handle_request(req, Some(api_key), None).await;

    assert!(
        response.error.is_none(),
        "Expected success with correct key: {:?}",
        response.error
    );
}

#[tokio::test]
async fn test_rpc_no_auth_when_disabled() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain);

    let req = make_request("net_peerCount", Some(json!([])));
    let response = rpc_server.handle_request(req, None, None).await;

    assert!(response.error.is_none(), "No auth required when disabled");
}

// --- Rate limiting tests ---

#[tokio::test]
async fn test_rpc_per_ip_rate_limit() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let mut rpc_server =
        RpcServer::without_auth_with_chain_id(blockchain.clone(), irondag::types::DEFAULT_CHAIN_ID);

    // 5 tokens, 1 refill per second - burst of 5 then limit
    let limiter = Arc::new(PerIpRateLimiter::new(5, 1.0));
    rpc_server.set_per_ip_rate_limiter(limiter);

    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    // First 5 should succeed
    for i in 0..5 {
        let r = make_request("net_peerCount", Some(json!([])));
        let response = rpc_server.handle_request(r, None, Some(ip)).await;
        assert!(response.error.is_none(), "Request {} should succeed", i + 1);
    }

    // 6th should be rate limited
    let r = make_request("net_peerCount", Some(json!([])));
    let response = rpc_server.handle_request(r, None, Some(ip)).await;
    assert!(
        response.error.is_some(),
        "6th request should be rate limited"
    );
    let err = response.error.unwrap();
    assert!(
        err.message.contains("Rate limit") || err.code == -32005,
        "Expected rate limit error: {:?}",
        err
    );
}

#[tokio::test]
async fn test_rpc_different_ips_separate_buckets() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let mut rpc_server =
        RpcServer::without_auth_with_chain_id(blockchain.clone(), irondag::types::DEFAULT_CHAIN_ID);
    rpc_server.set_per_ip_rate_limiter(Arc::new(PerIpRateLimiter::new(2, 1.0)));

    let ip1: IpAddr = "192.168.1.1".parse().unwrap();
    let ip2: IpAddr = "192.168.1.2".parse().unwrap();

    // Exhaust ip1's bucket (2 requests)
    for _ in 0..2 {
        let rq = make_request("net_peerCount", Some(json!([])));
        let r = rpc_server.handle_request(rq, None, Some(ip1)).await;
        assert!(r.error.is_none());
    }
    let rq = make_request("net_peerCount", Some(json!([])));
    let r = rpc_server.handle_request(rq, None, Some(ip1)).await;
    assert!(r.error.is_some(), "ip1 should be rate limited");

    // ip2 should still get through (separate bucket)
    let rq = make_request("net_peerCount", Some(json!([])));
    let r = rpc_server.handle_request(rq, None, Some(ip2)).await;
    assert!(r.error.is_none(), "ip2 should have own bucket");
}

/// A call refused for its API key uses up the caller's budget like any other. Past it,
/// even the right key gets the rate limit error, from that address only.
#[tokio::test]
async fn test_rpc_wrong_keys_count_against_the_rate_limit() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let mut rpc_server = RpcServer::with_auth(blockchain, "correct-key".to_string());
    rpc_server.set_per_ip_rate_limiter(Arc::new(PerIpRateLimiter::new(3, 0.0)));
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let other: IpAddr = "203.0.113.8".parse().unwrap();

    let calls = [
        (None, ip, Some(-32001)),
        (Some("wrong-key"), ip, Some(-32001)),
        (Some("another-key"), ip, Some(-32001)),
        (Some("wrong-key"), ip, Some(-32005)),
        (Some("correct-key"), ip, Some(-32005)),
        (Some("correct-key"), other, None),
    ];
    for (i, (key, from, code)) in calls.into_iter().enumerate() {
        let request = make_request("irondag_getNodeStatus", Some(json!([])));
        let r = rpc_server.handle_request(request, key, Some(from)).await;
        assert_eq!(r.error.map(|e| e.code), code, "call {i}");
    }
}

// --- Batch, timeout and transaction submission limits ---

#[tokio::test]
async fn test_rpc_batch_over_limit_rejected() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain);

    let batch: Vec<_> = (0..101)
        .map(|_| make_request("eth_chainId", None))
        .collect();
    let bytes = rpc_server.handle_batch_serialized(batch, None, None).await;
    let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert!(
        reply.is_object(),
        "oversized batch must get one error, not results"
    );
    assert_eq!(reply["error"]["code"], -32600);
    assert!(reply["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Batch too large"));
}

#[tokio::test]
async fn test_rpc_batch_within_limit_keeps_ids() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain);

    let batch: Vec<_> = (0..3)
        .map(|i| JsonRpcRequest {
            id: Some(json!(i)),
            ..make_request("eth_chainId", None)
        })
        .collect();
    let bytes = rpc_server.handle_batch_serialized(batch, None, None).await;
    let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    let items = reply.as_array().expect("batch reply is an array");
    assert_eq!(items.len(), 3);
    for (i, item) in items.iter().enumerate() {
        assert_eq!(item["id"], json!(i));
        assert!(item.get("error").is_none(), "unexpected error: {}", item);
    }
}

#[tokio::test]
async fn test_rpc_tx_submission_rate_limited_per_ip() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let mut rpc_server =
        RpcServer::without_auth_with_chain_id(blockchain, irondag::types::DEFAULT_CHAIN_ID);
    rpc_server.set_tx_submission_rate_limiter(Arc::new(PerIpRateLimiter::new(2, 0.0)));

    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let other: IpAddr = "203.0.113.8".parse().unwrap();
    let send = || make_request("irondag_sendRawTransaction", Some(json!(["0x00"])));
    let limited = |r: &irondag::rpc::JsonRpcResponse| {
        r.error
            .as_ref()
            .is_some_and(|e| e.message.contains("Transaction submission rate limit"))
    };

    // The first two submissions pass the limiter (they then fail decoding, which is fine).
    for _ in 0..2 {
        let r = rpc_server.handle_request(send(), None, Some(ip)).await;
        assert!(!limited(&r), "submission within budget was rate limited");
    }
    let r = rpc_server.handle_request(send(), None, Some(ip)).await;
    assert!(
        limited(&r),
        "third submission should be rate limited: {:?}",
        r.error
    );

    // Reads from the same IP and submissions from another IP are unaffected.
    let r = rpc_server
        .handle_request(make_request("eth_chainId", None), None, Some(ip))
        .await;
    assert!(r.error.is_none());
    let r = rpc_server.handle_request(send(), None, Some(other)).await;
    assert!(!limited(&r));
}

/// The error total in the metrics holds every refusal, not only the calls a method failed.
#[tokio::test]
async fn test_rpc_refusals_count_as_errors() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let mut rpc_server = RpcServer::with_auth(blockchain, "correct-key".to_string());
    rpc_server.set_per_ip_rate_limiter(Arc::new(PerIpRateLimiter::new(4, 0.0)));
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let old_version = JsonRpcRequest {
        jsonrpc: "1.0".to_string(),
        ..make_request("eth_chainId", None)
    };

    // (request, key, error code, errors counted so far)
    let calls = [
        (make_request("eth_chainId", None), None, None, 0),
        (
            make_request("eth_accounts", None),
            Some("wrong-key"),
            Some(-32001),
            1,
        ),
        (old_version, None, Some(-32600), 2),
        (
            make_request("no_such_method", None),
            Some("correct-key"),
            Some(-32601),
            3,
        ),
        (make_request("eth_chainId", None), None, Some(-32005), 4),
    ];
    for (i, (request, key, code, errors)) in calls.into_iter().enumerate() {
        let r = rpc_server.handle_request(request, key, Some(ip)).await;
        assert_eq!(r.error.map(|e| e.code), code, "call {i}");
        assert_eq!(rpc_server.get_rpc_errors_total(), errors, "call {i}");
    }
    assert_eq!(rpc_server.get_rpc_requests_total(), 5);
}

#[tokio::test(start_paused = true)]
async fn test_rpc_timeout_counts_as_an_error() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let rpc_server = RpcServer::without_auth(blockchain.clone());
    let _busy = blockchain.write().await;

    let address = format!("0x{}", "11".repeat(20));
    let request = make_request("eth_getBalance", Some(json!([address, "latest"])));
    let r = rpc_server
        .handle_request_with_timeout(request, None, None)
        .await;
    assert!(r.error.unwrap().message.contains("timed out"));
    assert_eq!(rpc_server.get_rpc_errors_total(), 1);
}
