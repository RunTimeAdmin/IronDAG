use super::*;

/// Only a connection from the trusted proxy may name another client address.
#[tokio::test]
async fn client_address_comes_from_the_trusted_proxy_only() {
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let proxy = ip("127.0.0.1");
    let mut server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
    assert_eq!(server.client_ip(proxy, Some("203.0.113.9")), proxy);
    server.set_trusted_proxy(Some(proxy));
    assert_eq!(
        server.client_ip(proxy, Some("203.0.113.9")),
        ip("203.0.113.9")
    );
    assert_eq!(server.client_ip(proxy, Some("not an address")), proxy);
    assert_eq!(server.client_ip(proxy, None), proxy);
    let direct = ip("198.51.100.4");
    assert_eq!(server.client_ip(direct, Some("203.0.113.9")), direct);

    // A node listening on `::` sees an IPv4 proxy at its address mapped into IPv6.
    let mapped = ip("::ffff:127.0.0.1");
    for named in [proxy, mapped] {
        server.set_trusted_proxy(Some(named));
        for seen in [proxy, mapped] {
            assert_eq!(
                server.client_ip(seen, Some("203.0.113.9")),
                ip("203.0.113.9"),
                "proxy given as {named}, seen as {seen}"
            );
        }
    }
}

/// An account whose balance can't be read is not an empty one: once the database
/// fails, calls get an error instead of a balance of 0.
#[tokio::test]
async fn no_balance_is_served_from_a_failed_database() {
    use std::sync::atomic::Ordering;
    let (db, broken) = crate::storage::tests::failing_database();
    let db = Arc::new(db);
    let chain = Blockchain::with_storage(db.clone()).unwrap();
    let (first, second) = (Address([7u8; 20]), Address([8u8; 20]));
    for address in [&first, &second] {
        crate::storage::StateStore::new(&db)
            .put_balance(address, 5)
            .unwrap();
    }
    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let balance = |address: Address| {
        let params = json!([format!("0x{}", hex::encode(address)), "latest"]);
        call(&server, "eth_getBalance", params)
    };
    assert_eq!(balance(first).await.result, Some(json!("0x5")));

    broken.store(true, Ordering::SeqCst);
    let reply = balance(second).await;
    assert_eq!(reply.result, None);
    assert_eq!(reply.error.unwrap().code, RPC_RESOURCE_UNAVAILABLE);
}

/// `eth_call` runs outside the chain lock: while a long call runs, a block can
/// take the write lock at once instead of waiting for the call to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_call_leaves_the_chain_lock_free() {
    let mut chain = Blockchain::new();
    let executor = crate::evm::EvmTransactionExecutor::new();
    let contract = Address([7u8; 20]);
    // JUMPDEST, PUSH1 0, JUMP: loops until its 10M gas runs out.
    executor
        .state()
        .store_contract(contract, hex::decode("5b600056").unwrap());
    chain.evm_enabled = true;
    chain.evm_executor = Some(executor);
    let chain = Arc::new(RwLock::new(chain));
    let server = Arc::new(RpcServer::without_auth(chain.clone()));
    let call = json!([{
        "to": format!("0x{}", hex::encode(contract)),
        "data": "0x00",
        "gas": "0x989680"
    }]);
    let running = tokio::spawn(async move { server.eth_call(Some(call)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let writer = tokio::time::timeout(Duration::from_millis(200), chain.write()).await;
    assert!(writer.is_ok(), "a block waited for the call");
    drop(writer);
    assert!(!running.is_finished(), "the call ended too soon to test");
    // Out of gas: the call fails, as it did before.
    assert!(running.await.unwrap().is_err());
}

/// A call that runs while a block writes state must not mix the two states. The
/// contract reads slot 0, loops, then reads slot 1. Both slots go from 0 to 1
/// during the loop, so a single run would return (0, 1). The write count
/// changed under it, so the call runs again and returns (1, 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_overlaps_a_state_write_runs_again() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
    let executor = crate::evm::EvmTransactionExecutor::with_database(db.clone());
    let contract = Address([9u8; 20]);
    // SLOAD 0; 400,000 turns of a countdown loop; SLOAD 1; return both words.
    let code = "600054\
                62061a80\
                5b600190038060075750\
                600154\
                602052600052\
                60406000f3";
    executor
        .state()
        .store_contract(contract, hex::decode(code).unwrap());
    chain.evm_enabled = true;
    chain.evm_executor = Some(executor);
    let server = Arc::new(RpcServer::without_auth(Arc::new(RwLock::new(chain))));
    let call = json!([{
        "to": format!("0x{}", hex::encode(contract)),
        "data": "0x00",
        "gas": "0x1c9c380"
    }]);
    let running = tokio::spawn(async move { server.eth_call(Some(call)).await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    let store = crate::storage::StateStore::new(&db);
    let mut one = [0u8; 32];
    one[31] = 1;
    store
        .put_contract_storage(&contract, &[0u8; 32], &one)
        .unwrap();
    store.put_contract_storage(&contract, &one, &one).unwrap();
    assert!(!running.is_finished(), "the call ended before the write");

    let output = running.await.unwrap().unwrap();
    let output = hex::decode(output.as_str().unwrap().trim_start_matches("0x")).unwrap();
    assert_eq!((output[31], output[63]), (1, 1), "{output:?}");
}

/// `eth_call` runs with at most a block's gas, whatever the request asks for.
#[tokio::test]
async fn eth_call_gas_is_capped_at_a_block() {
    let mut chain = Blockchain::new();
    let executor = crate::evm::EvmTransactionExecutor::new();
    let contract = Address([7u8; 20]);
    // GAS, then return it as a 32-byte word.
    executor
        .state()
        .store_contract(contract, hex::decode("5a60005260206000f3").unwrap());
    chain.evm_enabled = true;
    chain.evm_executor = Some(executor);
    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let call = json!([{
        "to": format!("0x{}", hex::encode(contract)),
        "data": "0x00",
        "gas": "0xffffffffffffffff"
    }]);
    let reply = server.eth_call(Some(call)).await.unwrap();
    let left = u128::from_str_radix(reply.as_str().unwrap().trim_start_matches("0x"), 16);
    let left = left.unwrap();
    let cap = crate::blockchain::MAX_BLOCK_GAS as u128;
    assert!(left <= cap && left > cap - 100_000, "{left}");
}

/// `eth_call` and `eth_estimateGas` run with the node's chain ID, so `CHAINID`
/// in a call matches `eth_chainId`.
#[tokio::test]
async fn a_call_sees_the_node_chain_id() {
    let mut chain = Blockchain::new();
    chain.set_chain_id(4242);
    let executor = crate::evm::EvmTransactionExecutor::new();
    let contract = Address([7u8; 20]);
    // CHAINID, then return it as a 32-byte word.
    executor
        .state()
        .store_contract(contract, hex::decode("4660005260206000f3").unwrap());
    chain.evm_enabled = true;
    chain.evm_executor = Some(executor);
    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let call = json!([{ "to": format!("0x{}", hex::encode(contract)), "data": "0x00" }]);
    let reply = server.eth_call(Some(call)).await.unwrap();
    let word = reply.as_str().unwrap().trim_start_matches("0x");
    assert_eq!(
        u64::from_str_radix(&word[48..], 16).unwrap(),
        4242,
        "{word}"
    );
}

/// A node whose contract at the returned address has `code` (hex).
fn server_with_contract(code: &str) -> (RpcServer, String) {
    let mut chain = Blockchain::new();
    let executor = crate::evm::EvmTransactionExecutor::new();
    let contract = Address([7u8; 20]);
    executor
        .state()
        .store_contract(contract, hex::decode(code).unwrap());
    chain.evm_enabled = true;
    chain.evm_executor = Some(executor);
    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    (server, format!("0x{}", hex::encode(contract)))
}

/// `eth_call` reads the call data from `input` as well as `data`, as
/// `eth_estimateGas` does, and a null `input` leaves `data` in force.
#[tokio::test]
async fn a_call_reads_input_as_well_as_data() {
    // CALLDATALOAD 0, then return it as a 32-byte word.
    let (server, to) = server_with_contract("60003560005260206000f3");
    let word = format!("0x{}", "ab".repeat(32));
    for call_obj in [
        json!({ "to": to, "data": word }),
        json!({ "to": to, "input": word }),
        json!({ "to": to, "input": null, "data": word }),
    ] {
        let response = call(&server, "eth_call", json!([call_obj, "latest"])).await;
        assert_eq!(response.result, Some(json!(word)), "{call_obj}");
    }
}

/// A call that names no gas may use a block's worth, in `eth_call` and in the estimate.
/// Client libraries leave it out, and a read or a deployment can need many millions.
#[tokio::test]
async fn a_call_without_gas_may_use_a_blocks_worth() {
    // GAS, then return it as a 32-byte word.
    let (server, to) = server_with_contract("5a60005260206000f3");
    let params = json!([{ "to": to, "data": "0x00" }]);
    let left = call(&server, "eth_call", params).await.result.unwrap();
    let left = u64::from_str_radix(&left.as_str().unwrap()[2..], 16).unwrap();
    assert!(left > crate::blockchain::MAX_BLOCK_GAS - 100_000, "{left}");

    // One write at the 2.46 MB mark: the memory alone costs about 11.8 million gas.
    let (server, to) = server_with_contract("6000622599005200");
    let params = json!([{ "to": to, "data": "0x00" }]);
    let gas = call(&server, "eth_estimateGas", params)
        .await
        .result
        .unwrap();
    let gas = u64::from_str_radix(&gas.as_str().unwrap()[2..], 16).unwrap();
    assert!((11_800_000..14_000_000).contains(&gas), "{gas}");
}

/// A revert is error 3 with the bytes the contract returned in `data`, as Ethereum
/// clients expect, from `eth_call` and from `eth_estimateGas`. Any other failure
/// is -32000 from both.
#[tokio::test]
async fn a_revert_returns_the_contracts_data() {
    // PUSH1 0xab, MSTORE8 at 0, REVERT with that one byte.
    let (server, to) = server_with_contract("60ab60005360016000fd");
    for method in ["eth_call", "eth_estimateGas"] {
        let params = json!([{ "to": to, "data": "0x01" }]);
        let error = call(&server, method, params).await.error.expect(method);
        assert_eq!(error.code, RPC_EXECUTION_REVERTED, "{method}");
        assert_eq!(error.message, "execution reverted", "{method}");
        assert_eq!(error.data, Some(json!("0xab")), "{method}");
    }

    let (server, to) = server_with_contract("fe"); // INVALID
    for method in ["eth_call", "eth_estimateGas"] {
        let params = json!([{ "to": to, "data": "0x01" }]);
        let error = call(&server, method, params).await.error.expect(method);
        assert_eq!(error.code, -32000, "{method}");
    }

    // A deployment whose code uses MCOPY, which Shanghai doesn't have.
    let params = json!([{ "data": "0x6001600060005e00" }]);
    let error = call(&server, "eth_estimateGas", params).await.error;
    assert_eq!(error.expect("MCOPY").code, -32000);
}

/// `irondag_getAddressTransactions` returns at most `MAX_ADDRESS_TRANSACTIONS`,
/// whatever limit the request asks for.
#[tokio::test]
async fn the_address_history_limit_is_capped() {
    let server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
    let address = format!("0x{}", hex::encode([1u8; 20]));
    let reply = server
        .irondag_get_address_transactions(Some(json!([address, 1_000_000])))
        .await
        .unwrap();
    assert_eq!(reply["limit"], json!(MAX_ADDRESS_TRANSACTIONS));
}

/// An optional parameter of the wrong type is refused. It used to be swapped for the
/// default: blocks of stream 5 were stream A's, and a 30-minute window sent as "30m" was
/// 60 seconds. Text without 0x is refused too, since "10" would be read as 16.
#[tokio::test]
async fn an_optional_parameter_that_cannot_be_read_is_refused() {
    let server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
    let address = format!("0x{}", hex::encode([1u8; 20]));
    for bad in [
        json!("10"),
        json!("30m"),
        json!("0x"),
        json!(-1),
        json!(1.5),
        json!(true),
        json!([5]),
    ] {
        for (method, params) in [
            ("irondag_getTps", json!([bad])),
            ("irondag_getBlocksByStream", json!(["A", bad])),
            ("irondag_getMevMetrics", json!([bad])),
            ("irondag_getAddressTransactions", json!([address, bad])),
        ] {
            let error = call(&server, method, params).await.error;
            assert_eq!(error.map(|e| e.code), Some(-32602), "{method} {bad}");
        }
    }
    for (method, params) in [
        ("irondag_getBlocksByStream", json!([5])),
        ("irondag_getBlocksByStream", json!({ "stream": "B" })),
        ("irondag_getTps", json!({ "seconds": 10 })),
    ] {
        let error = call(&server, method, params.clone()).await.error;
        assert_eq!(error.map(|e| e.code), Some(-32602), "{method} {params}");
    }
}

/// A number may be a JSON number or 0x hex, and a null or missing one is the default.
#[tokio::test]
async fn an_optional_number_is_a_number_or_hex() {
    let server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
    let address = format!("0x{}", hex::encode([1u8; 20]));
    for (params, limit) in [
        (json!([address]), 50),
        (json!([address, null]), 50),
        (json!([address, 20]), 20),
        (json!([address, "0x14"]), 20),
    ] {
        let reply = call(&server, "irondag_getAddressTransactions", params.clone()).await;
        assert_eq!(reply.result.unwrap()["limit"], json!(limit), "{params}");
    }
    for (method, params) in [
        ("irondag_getTps", json!([])),
        ("irondag_getTps", json!([null])),
        ("irondag_getTps", json!([10])),
        ("irondag_getTps", json!(["0xa"])),
        ("irondag_getBlocksByStream", json!([])),
        ("irondag_getBlocksByStream", json!(["b", null])),
        ("irondag_getBlocksByStream", json!(["B", "0x5"])),
    ] {
        let reply = call(&server, method, params.clone()).await;
        assert!(
            reply.error.is_none(),
            "{method} {params}: {:?}",
            reply.error
        );
    }
}

/// `irondag_getAddressTransactions` covers the whole chain. It used to look through
/// the last 1,000 blocks, about an hour on the public testnet.
#[tokio::test]
async fn the_address_history_reaches_past_a_thousand_blocks() {
    let mut chain = Blockchain::new();
    let key = crate::pqc::PqAccount::new_ml_dsa_87();
    let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
    let mut tx = Transaction::new(key.address(), Address([9u8; 20]), 1, fee, 0)
        .with_chain_id(crate::types::DEFAULT_CHAIN_ID);
    tx.gas_limit = 50_000;
    tx.hash = tx.calculate_hash();
    let tx = tx.sign_pq(&key).unwrap();
    chain.set_balance(key.address(), 1 + fee).unwrap();
    let mut parents = vec![];
    for number in 0..=1_002 {
        let mut header = create_test_block(number, parents).header;
        header.cumulative_work = chain
            .expected_cumulative_work(&header.parent_hashes, header.stream_type, header.difficulty)
            .unwrap();
        let txs = if number == 1 {
            vec![tx.clone()]
        } else {
            vec![]
        };
        let block = crate::blockchain::Block::new(header, txs);
        parents = vec![block.hash];
        chain.add_block_unchecked(block).await.unwrap();
    }

    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    for (address, direction) in [
        (key.address(), "outgoing"),
        (Address([9u8; 20]), "incoming"),
    ] {
        let address = format!("0x{}", hex::encode(address));
        let reply = server
            .irondag_get_address_transactions(Some(json!([address])))
            .await
            .unwrap();
        assert_eq!(reply["total"], json!(1));
        let found = &reply["transactions"][0];
        assert_eq!(found["hash"], format!("0x{}", hex::encode(tx.hash)));
        assert_eq!(found["block_number"], "0x1");
        assert_eq!(found["direction"], direction);
    }
}

/// A call that reverts pays its fee and is in the history, but its value never moved.
/// The history says so, or a wallet shows it as a payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_address_history_tells_failed_transactions_apart() {
    let dir = tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
    chain.evm_enabled = true;
    chain.evm_executor = Some(crate::evm::EvmTransactionExecutor::with_database(db));
    let genesis = create_test_block(0, vec![]);
    let mut parent = genesis.hash;
    chain.add_block_unchecked(genesis).await.unwrap();
    let key = crate::pqc::PqAccount::new_dilithium3();
    let gas_limit = 200_000;
    let fee = u128::from(gas_limit) * crate::mining::BASE_FEE_INITIAL;
    chain.set_balance(key.address(), 10 * fee).unwrap();

    // Deploys a contract that reverts whatever it is sent: PUSH1 0, DUP1, REVERT.
    let deploy = hex::decode("63600080fd6000526004601cf3").unwrap();
    let mut contract = Address::zero();
    let mut hashes = vec![];
    for (nonce, value, data) in [(0, 0, deploy), (1, 5, vec![1])] {
        let tx =
            Transaction::with_data(key.address(), contract, value, fee, nonce, data, gas_limit)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign_pq(&key)
                .unwrap();
        let mut header = create_test_block(nonce + 1, vec![parent]).header;
        header.cumulative_work = chain
            .expected_cumulative_work(&header.parent_hashes, header.stream_type, header.difficulty)
            .unwrap();
        let block = crate::blockchain::Block::new(header, vec![tx.clone()]);
        parent = block.hash;
        chain.add_block_unchecked(block).await.unwrap();
        let receipt = chain.get_tx_receipt(&tx.hash).unwrap();
        if let Some(address) = receipt.contract_address {
            contract = Address(address);
        }
        hashes.push(format!("0x{}", hex::encode(tx.hash)));
    }

    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let history = |address: Address| {
        let server = &server;
        async move {
            let params = json!([address.to_string()]);
            let reply = call(server, "irondag_getAddressTransactions", params).await;
            let reply = reply.result.unwrap();
            let entries = reply["transactions"].as_array().unwrap().clone();
            let pick = |entry: Value| (entry["hash"].clone(), entry["status"].clone());
            entries.into_iter().map(pick).collect::<Vec<_>>()
        }
    };
    let failed = (json!(hashes[1]), json!("0x0"));
    let deployed = (json!(hashes[0]), json!("0x1"));
    assert_eq!(history(contract).await, std::slice::from_ref(&failed));
    assert_eq!(history(key.address()).await, [failed, deployed]);
}

// =========================================================================
// Error helper function tests
// =========================================================================

/// Every error code means one thing. Unauthorized and block-not-found once
/// shared -32001, so a client could not tell them apart by code.
#[test]
fn test_error_codes_are_distinct() {
    let codes = [
        RPC_PARSE_ERROR,
        RPC_INVALID_REQUEST,
        RPC_METHOD_NOT_FOUND,
        RPC_INVALID_PARAMS,
        RPC_INTERNAL_ERROR,
        RPC_UNAUTHORIZED,
        RPC_BLOCK_NOT_FOUND,
        RPC_TX_NOT_FOUND,
        RPC_INVALID_ADDRESS,
        RPC_INVALID_TX,
        RPC_RATE_LIMITED,
        RPC_RESOURCE_UNAVAILABLE,
    ];
    let unique: std::collections::HashSet<i32> = codes.iter().copied().collect();
    assert_eq!(unique.len(), codes.len(), "{codes:?}");
    // Clients check for -32001 on a missing or wrong key.
    assert_eq!(RPC_UNAUTHORIZED, -32001);
}

#[test]
fn test_rpc_error() {
    let error = rpc_error(-32000, "Test error message");
    assert_eq!(error.code, -32000);
    assert_eq!(error.message, "Test error message");
    assert!(error.data.is_none());
}

#[test]
fn test_missing_params_error() {
    let error = missing_params_error();
    assert_eq!(error.code, RPC_INVALID_PARAMS);
    assert_eq!(error.message, "Invalid params");
}

#[test]
fn test_invalid_param_error() {
    let error = invalid_param_error("address");
    assert_eq!(error.code, RPC_INVALID_PARAMS);
    assert_eq!(error.message, "Invalid address parameter");
}

// =========================================================================
// Parameter extraction helper tests
// =========================================================================

#[test]
fn test_extract_str_param_valid() {
    let params = vec![json!("test_value"), json!(123)];
    let result = extract_str_param(&params, 0);
    assert_eq!(result, Some("test_value"));
}

#[test]
fn test_extract_str_param_not_string() {
    let params = vec![json!(123), json!("test")];
    let result = extract_str_param(&params, 0);
    assert_eq!(result, None);
}

#[test]
fn test_extract_str_param_out_of_bounds() {
    let params = vec![json!("test")];
    let result = extract_str_param(&params, 5);
    assert_eq!(result, None);
}

#[test]
fn test_extract_address_param_valid() {
    let params = vec![json!("0x1234567890123456789012345678901234567890")];
    let result = extract_address_param(&params, 0);
    assert!(result.is_ok());
    let addr = result.unwrap();
    assert_eq!(addr.0[0], 0x12);
    assert_eq!(addr.0[19], 0x90);
}

#[test]
fn test_extract_address_param_invalid_length() {
    let params = vec![json!("0x1234")];
    let result = extract_address_param(&params, 0);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code, RPC_INVALID_ADDRESS);
}

#[test]
fn test_extract_address_param_missing() {
    let params: Vec<Value> = vec![];
    let result = extract_address_param(&params, 0);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code, RPC_INVALID_PARAMS);
}

#[test]
fn test_extract_hash_param_valid() {
    let hash_str = "0x1234567890123456789012345678901234567890123456789012345678901234";
    let params = vec![json!(hash_str)];
    let result = extract_hash_param(&params, 0);
    assert!(result.is_ok());
}

#[test]
fn test_extract_hash_param_invalid_length() {
    let params = vec![json!("0x1234")];
    let result = extract_hash_param(&params, 0);
    assert!(result.is_err());
}

// =========================================================================
// Validation helper tests
// =========================================================================

#[test]
fn test_validate_hex_valid() {
    assert!(validate_hex("0xdeadbeef").is_ok());
    assert!(validate_hex("0x").is_ok());
    assert!(validate_hex("0x1234567890abcdef").is_ok());
}

#[test]
fn test_validate_hex_missing_prefix() {
    let result = validate_hex("deadbeef");
    assert!(result.is_err());
    assert!(result.unwrap_err().message.contains("must start with 0x"));
}

#[test]
fn test_validate_hex_invalid_chars() {
    let result = validate_hex("0xgggg");
    assert!(result.is_err());
    assert!(result.unwrap_err().message.contains("Invalid hex"));
}

#[test]
fn test_validate_address_valid() {
    assert!(validate_address("0x1234567890123456789012345678901234567890").is_ok());
}

#[test]
fn test_validate_address_too_short() {
    let result = validate_address("0x1234");
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code, RPC_INVALID_ADDRESS);
}

#[test]
fn test_validate_address_too_long() {
    let result = validate_address("0x123456789012345678901234567890123456789012");
    assert!(result.is_err());
}

#[test]
fn test_validate_hash_valid() {
    let hash = "0x1234567890123456789012345678901234567890123456789012345678901234";
    assert!(validate_hash(hash).is_ok());
}

#[test]
fn test_validate_hash_too_short() {
    let result = validate_hash("0x1234");
    assert!(result.is_err());
}

#[test]
fn test_validate_block_param_tags() {
    assert!(validate_block_param("latest").is_ok());
    assert!(validate_block_param("pending").is_ok());
    assert!(validate_block_param("earliest").is_ok());
    assert!(validate_block_param("safe").is_ok());
    assert!(validate_block_param("finalized").is_ok());
}

#[test]
fn test_validate_block_param_hex() {
    assert!(validate_block_param("0x1a").is_ok());
    assert!(validate_block_param("0x0").is_ok());
}

#[test]
fn test_validate_block_param_unreasonably_high() {
    let result = validate_block_param("0x2540be401"); // 10_000_000_001 (just over the limit)
    assert!(result.is_err());
    assert!(result.unwrap_err().message.contains("unreasonably high"));
}

// =========================================================================
// Method classification tests
// =========================================================================

/// The health method says when a fork starts and which peers are not ready.
#[tokio::test]
async fn test_network_health_shows_the_fork_schedule() {
    use crate::consensus::forks::ForkSchedule;
    let chain = create_test_blockchain();
    for forks in [
        ForkSchedule::default(),
        ForkSchedule::for_chain(1, Some(500), None, None).unwrap(),
        ForkSchedule::for_chain(1, Some(500), Some(700), None).unwrap(),
        ForkSchedule::for_chain(1, Some(500), Some(700), Some(900)).unwrap(),
    ] {
        let mut network =
            crate::network::NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());
        network.set_forks(forks);
        let mut server = RpcServer::without_auth(chain.clone());
        server.set_network_manager(Arc::new(network));
        let health = server.irondag_get_network_health().await.unwrap();
        let expected: Vec<serde_json::Value> = [
            ("fork5", forks.fork5_height()),
            ("fork6", forks.fork6_height()),
            ("fork7", forks.fork7_height()),
        ]
        .into_iter()
        .filter_map(|(name, fork)| {
            fork.map(|height| {
                serde_json::json!({
                    "name": name,
                    "height": height,
                    "active": false,
                    "blocks_remaining": height,
                })
            })
        })
        .collect();
        let expected = serde_json::Value::from(expected);
        assert_eq!(health["forks"], expected);
        assert_eq!(health["peers_not_ready"], 0);
        assert_eq!(health["peers_on_newer_rules"], 0);
    }
}

#[test]
fn test_is_public_method() {
    assert!(is_public_method("eth_blockNumber"));
    assert!(is_public_method("net_version"));
    assert!(is_public_method("eth_chainId"));
    assert!(is_public_method("irondag_getDagStats"));
    assert!(is_public_method("irondag_getNetworkHealth"));
}

#[test]
fn test_explorer_reads_are_public() {
    for m in [
        "eth_getBlockByNumber",
        "eth_getBlockByHash",
        "eth_getTransactionByHash",
        "eth_getTransactionReceipt",
        "eth_getBalance",
        "eth_getTransactionCount",
        "irondag_getAddressTransactions",
        "net_peerCount",
    ] {
        assert!(is_public_method(m), "{} should be public", m);
        assert!(!is_state_changing_method(m), "{} must be read-only", m);
    }
    // Writes, node control and the faucet still need the key.
    for m in [
        "eth_sendTransaction",
        "irondag_sendRawTransaction",
        "irondag_faucet",
        "irondag_startMining",
        "irondag_getNodeStatus",
        "eth_getLogs",
    ] {
        assert!(!is_public_method(m), "{} must need the key", m);
    }
}

/// Ethereum libraries ask for the node's name to see whether it is there, web3.py's
/// `is_connected` for one, so the answer needs no key.
#[tokio::test]
async fn the_client_version_needs_no_key() {
    let server = RpcServer::with_auth(create_test_blockchain(), "test_key".to_string());
    let reply = call(&server, "web3_clientVersion", json!([])).await;
    let version = concat!("irondag/v", env!("CARGO_PKG_VERSION"));
    assert_eq!(reply.result, Some(json!(version)));
}

#[test]
fn test_is_public_method_private() {
    assert!(!is_public_method("eth_sendRawTransaction"));
    assert!(!is_public_method("irondag_restoreSnapshot"));
    assert!(!is_public_method("unknown_method"));
}

#[test]
fn test_is_state_changing_method() {
    assert!(is_state_changing_method("eth_sendRawTransaction"));
    assert!(is_state_changing_method("irondag_sendRawTransaction"));
    assert!(is_state_changing_method("eth_sendTransaction"));
    assert!(is_state_changing_method("irondag_faucet"));
}

#[test]
fn test_is_state_changing_method_readonly() {
    assert!(!is_state_changing_method("eth_getBalance"));
    assert!(!is_state_changing_method("eth_blockNumber"));
}

#[test]
fn test_is_read_method() {
    assert!(is_read_method("eth_getBalance"));
    assert!(is_read_method("eth_blockNumber"));
    assert!(!is_read_method("eth_sendRawTransaction"));
}

// =========================================================================
// EIP-2718 Transaction Type Detection Tests (TEST-02)
// =========================================================================

/// Test the EIP-2718 envelope detection logic
/// Legacy transactions start with RLP list prefix (0xc0-0xff), so first byte > 0x7f
/// Typed transactions have first byte as the type (0x00-0x7f)

#[test]
fn test_eip2718_legacy_transaction_detection() {
    // Legacy transaction: first byte is RLP list prefix (0xc0-0xff), so > 0x7f
    // RLP encoding of empty list is 0xc0
    let legacy_tx = vec![0xc0]; // Empty RLP list
    assert!(!legacy_tx.is_empty());
    assert!(
        legacy_tx[0] > 0x7f,
        "Legacy tx first byte should be > 0x7f (RLP prefix)"
    );

    // Simulate the detection logic
    let (tx_type, _rlp_bytes): (u8, &[u8]) = if !legacy_tx.is_empty() && legacy_tx[0] <= 0x7f {
        (legacy_tx[0], &legacy_tx[1..])
    } else {
        (0u8, legacy_tx.as_slice())
    };
    assert_eq!(tx_type, 0, "Legacy transaction should have type 0");
}

#[test]
fn test_eip2718_eip1559_transaction_detection() {
    // EIP-1559 transaction: type 0x02, followed by RLP
    let eip1559_tx = vec![0x02, 0xc0]; // Type 2 + empty RLP
    assert!(!eip1559_tx.is_empty());
    assert!(
        eip1559_tx[0] <= 0x7f,
        "EIP-1559 tx first byte (0x02) should be <= 0x7f"
    );

    // Simulate the detection logic
    let (tx_type, rlp_bytes): (u8, &[u8]) = if !eip1559_tx.is_empty() && eip1559_tx[0] <= 0x7f {
        (eip1559_tx[0], &eip1559_tx[1..])
    } else {
        (0u8, eip1559_tx.as_slice())
    };
    assert_eq!(tx_type, 0x02, "Transaction type should be 0x02 (EIP-1559)");
    assert_eq!(
        rlp_bytes,
        &[0xc0],
        "RLP bytes should be the rest of the payload"
    );
}

#[test]
fn test_eip2718_eip2930_transaction_detection() {
    // EIP-2930 transaction: type 0x01 (access list transactions)
    let eip2930_tx = vec![0x01, 0xc0];
    assert!(!eip2930_tx.is_empty());
    assert!(eip2930_tx[0] <= 0x7f);

    let (tx_type, _rlp_bytes): (u8, &[u8]) = if !eip2930_tx.is_empty() && eip2930_tx[0] <= 0x7f {
        (eip2930_tx[0], &eip2930_tx[1..])
    } else {
        (0u8, eip2930_tx.as_slice())
    };
    assert_eq!(tx_type, 0x01, "Transaction type should be 0x01 (EIP-2930)");
}

#[test]
fn test_eip2718_unknown_type_handling() {
    // Unknown transaction type (e.g., 0x03 which is not yet standardized)
    let unknown_tx = vec![0x03, 0xc0];
    assert!(!unknown_tx.is_empty());
    assert!(
        unknown_tx[0] <= 0x7f,
        "Unknown tx type byte should still be <= 0x7f"
    );

    let (tx_type, _rlp_bytes): (u8, &[u8]) = if !unknown_tx.is_empty() && unknown_tx[0] <= 0x7f {
        (unknown_tx[0], &unknown_tx[1..])
    } else {
        (0u8, unknown_tx.as_slice())
    };
    assert_eq!(tx_type, 0x03, "Transaction type should be 0x03 (unknown)");
    // The code will handle unknown types during RLP parsing
}

#[test]
fn test_eip2718_empty_transaction() {
    // Empty transaction data
    let empty_tx: Vec<u8> = vec![];
    assert!(empty_tx.is_empty());

    // Should fall through to legacy path for empty data
    let (tx_type, rlp_bytes): (u8, &[u8]) = if !empty_tx.is_empty() && empty_tx[0] <= 0x7f {
        (empty_tx[0], &empty_tx[1..])
    } else {
        (0u8, empty_tx.as_slice())
    };
    assert_eq!(tx_type, 0, "Empty tx should default to type 0 (legacy)");
    assert!(rlp_bytes.is_empty());
}

#[test]
fn test_eip2718_boundary_values() {
    // Test boundary values for type byte
    // 0x7f is the maximum valid type byte for typed transactions
    let max_typed_tx = vec![0x7f, 0xc0];
    let (tx_type, _) = if !max_typed_tx.is_empty() && max_typed_tx[0] <= 0x7f {
        (max_typed_tx[0], &max_typed_tx[1..])
    } else {
        (0u8, max_typed_tx.as_slice())
    };
    assert_eq!(tx_type, 0x7f);

    // 0x80 is the minimum RLP string prefix, so > 0x7f means legacy
    let min_rlp_tx = vec![0x80];
    let (tx_type, _) = if !min_rlp_tx.is_empty() && min_rlp_tx[0] <= 0x7f {
        (min_rlp_tx[0], &min_rlp_tx[1..])
    } else {
        (0u8, min_rlp_tx.as_slice())
    };
    assert_eq!(tx_type, 0, "0x80 should be treated as legacy (RLP prefix)");
}

// =========================================================================
// Auth Logic Tests (TEST-03)
// =========================================================================

use crate::blockchain::Blockchain;
use tempfile::tempdir;

fn create_test_blockchain() -> Arc<RwLock<Blockchain>> {
    let blockchain = Blockchain::new();
    Arc::new(RwLock::new(blockchain))
}

#[test]
fn test_verify_api_key_valid_match() {
    let blockchain = create_test_blockchain();
    let api_key = "test_api_key_secret".to_string();
    let server = RpcServer::with_auth(blockchain, api_key.clone());

    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: "test".to_string(),
        params: None,
        id: None,
    };

    assert!(server.verify_api_key(&request, Some(&api_key)));
}

#[test]
fn test_verify_api_key_invalid_key() {
    let blockchain = create_test_blockchain();
    let api_key = "correct_api_key".to_string();
    let server = RpcServer::with_auth(blockchain, api_key);

    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: "test".to_string(),
        params: None,
        id: None,
    };

    // Wrong API key should fail
    assert!(!server.verify_api_key(&request, Some("wrong_key")));
}

#[test]
fn test_verify_api_key_missing_header() {
    let blockchain = create_test_blockchain();
    let api_key = "test_api_key".to_string();
    let server = RpcServer::with_auth(blockchain, api_key);

    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: "test".to_string(),
        params: None,
        id: None,
    };

    // Missing API key header should fail
    assert!(!server.verify_api_key(&request, None));
}

#[test]
fn test_verify_api_key_no_auth_configured() {
    let blockchain = create_test_blockchain();
    let server = RpcServer::without_auth(blockchain);

    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: "test".to_string(),
        params: None,
        id: None,
    };

    // When no auth is configured, verification should pass
    assert!(server.verify_api_key(&request, None));
    assert!(server.verify_api_key(&request, Some("any_key")));
}

fn numbered_response(i: u64) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        result: Some(json!("x".repeat(100))),
        error: None,
        id: Some(json!(i)),
    }
}

/// A batch reply is written as serde_json writes the array, and the first
/// response past the limit ends it: the rest are never produced.
#[tokio::test]
async fn batch_reply_stops_at_the_size_limit() {
    use futures::StreamExt;
    let all: Vec<JsonRpcResponse> = (0..10).map(numbered_response).collect();
    let whole = serde_json::to_vec(&all).unwrap();
    let stream = futures::stream::iter(all);
    assert_eq!(
        serialize_batch(stream, whole.len()).await,
        Ok(whole.clone())
    );
    let empty = futures::stream::iter(Vec::<JsonRpcResponse>::new());
    assert_eq!(serialize_batch(empty, 10).await, Ok(b"[]".to_vec()));

    let produced = std::sync::atomic::AtomicUsize::new(0);
    let counted = futures::stream::iter(0..10).map(|i| {
        produced.fetch_add(1, Ordering::Relaxed);
        numbered_response(i)
    });
    let one = serde_json::to_vec(&numbered_response(0)).unwrap().len();
    let result = serialize_batch(counted, 3 * one).await;
    assert!(matches!(result, Err(BatchTooLarge::Size(size)) if size > 3 * one));
    assert_eq!(produced.load(Ordering::Relaxed), 3);
}

/// eth_syncing is false until a sync pauses mining to catch up, then gives the
/// starting, current and highest downloaded block numbers, and false again after.
#[tokio::test]
async fn eth_syncing_reports_a_catch_up_in_progress() {
    let manager = Arc::new(crate::mining::mining_start_tests::idle_manager());
    let mut server = RpcServer::without_auth(create_test_blockchain());
    server.set_mining_manager(manager.clone());
    assert_eq!(server.eth_syncing(), Value::Bool(false));

    manager.pause_for_sync(0);
    manager.sync_saw_block(0x5a);
    let current = server
        .blockchain_cached_block_number
        .load(Ordering::Acquire);
    assert_eq!(
        server.eth_syncing(),
        json!({
            "startingBlock": "0x0",
            "currentBlock": format!("0x{:x}", current),
            "highestBlock": "0x5a",
        })
    );

    manager.resume_after_sync(false);
    assert_eq!(server.eth_syncing(), Value::Bool(false));
}

/// irondag_startMining on a node that is already mining keeps its one set of
/// mining loops and its streams (a single-stream node gets no Stream B).
#[tokio::test]
async fn test_start_mining_while_mining_is_a_no_op() {
    use crate::mining::mining_start_tests::{idle_manager, wait_for_tasks};
    let manager = Arc::new(idle_manager());
    manager.start_mining_single_stream().await;
    let mut server = RpcServer::without_auth(create_test_blockchain());
    server.set_mining_manager(manager.clone());

    let reply = server.irondag_start_mining(None).await.unwrap();
    assert_eq!(reply["status"], "already_running");
    // Stream A only.
    assert_eq!(manager.running_mining_tasks(), 1);

    server.irondag_stop_mining(None).await.unwrap();
    wait_for_tasks(&manager, 0).await;
    let reply = server.irondag_start_mining(None).await.unwrap();
    assert_eq!(reply["status"], "started");
    assert_eq!(manager.running_mining_tasks(), 1);

    manager.stop_mining().await;
    wait_for_tasks(&manager, 0).await;
}

/// A node that was given no miner address holds a placeholder no one has the key for.
/// irondag_startMining says so and mines nothing, unless the node mines already.
#[tokio::test]
async fn test_start_mining_needs_a_miner_address() {
    use crate::mining::mining_start_tests::{idle_manager, wait_for_tasks};
    let manager = Arc::new(idle_manager());
    let mut server = RpcServer::without_auth(create_test_blockchain());
    server.set_mining_manager(manager.clone());
    server.set_miner_address(crate::node::NodeConfig::default().miner_address);

    let err = server.irondag_start_mining(None).await.unwrap_err();
    assert_eq!(err.code, -32000);
    assert!(err.message.contains("--miner-address"), "{}", err.message);
    assert!(!*manager.is_mining().read().await);

    manager.start_mining_single_stream().await;
    let reply = server.irondag_start_mining(None).await.unwrap();
    assert_eq!(reply["status"], "already_running");

    manager.stop_mining().await;
    wait_for_tasks(&manager, 0).await;
}

/// D3b-4: state is derived from executing blocks, so a snapshot is not written
/// into the live chain. The call is refused and the chain is untouched.
#[tokio::test]
async fn test_restore_snapshot_is_refused() {
    let blockchain = create_test_blockchain();
    let blocks_before = blockchain.read().await.get_blocks().len();
    let server = RpcServer::with_auth(blockchain.clone(), "test_key".to_string());
    let err = server
        .irondag_restore_snapshot(Some(json!({ "filename": "snap.json" })), Some("test_key"))
        .await
        .unwrap_err();
    assert!(err.message.contains("not supported"), "{}", err.message);
    assert_eq!(blockchain.read().await.get_blocks().len(), blocks_before);
}

#[test]
fn test_requires_auth_with_api_key() {
    let blockchain = create_test_blockchain();
    let server = RpcServer::with_auth(blockchain, "test_key".to_string());

    // Private methods should require auth
    assert!(server.requires_auth("irondag_restoreSnapshot"));
    assert!(server.requires_auth("eth_sendRawTransaction"));

    // Public methods should not require auth
    assert!(!server.requires_auth("eth_blockNumber"));
    assert!(!server.requires_auth("net_version"));
}

#[test]
fn test_requires_auth_without_api_key() {
    let blockchain = create_test_blockchain();
    let server = RpcServer::without_auth(blockchain);

    // When no API key is set, nothing should require auth
    assert!(!server.requires_auth("irondag_restoreSnapshot"));
    assert!(!server.requires_auth("eth_sendRawTransaction"));
    assert!(!server.requires_auth("eth_blockNumber"));
}

// =========================================================================
// Snapshot Chain Continuity Tests (TEST-08)
// =========================================================================

/// Helper function to create a test block with specific block number
fn create_test_block(block_number: u64, parent_hashes: Vec<Hash>) -> crate::blockchain::Block {
    use crate::blockchain::{Block, BlockHeader};
    use crate::types::StreamType;

    let header = BlockHeader::new(
        parent_hashes,
        block_number,
        StreamType::StreamA,
        8,             // difficulty
        1_000_000_000, // base fee
    );
    Block::new(header, vec![])
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_valid_chain() {
    // Test that a valid continuous chain passes validation
    let blocks = vec![
        create_test_block(0, vec![]),
        create_test_block(1, vec![Hash([0u8; 32])]),
        create_test_block(2, vec![Hash([1u8; 32])]),
        create_test_block(3, vec![Hash([2u8; 32])]),
    ];

    // Validate chain continuity
    let mut expected_number = 0u64;
    let mut valid = true;
    for block in &blocks {
        if block.header.block_number != expected_number {
            valid = false;
            break;
        }
        expected_number += 1;
    }
    assert!(valid, "Valid chain should pass continuity check");
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_gap_detected() {
    // Test that a gap in block sequence is detected
    let blocks = vec![
        create_test_block(0, vec![]),
        create_test_block(1, vec![Hash([0u8; 32])]),
        // Gap: missing block 2
        create_test_block(3, vec![Hash([2u8; 32])]),
    ];

    // Validate chain continuity
    let mut expected_number = 0u64;
    let mut gap_detected = false;
    for block in &blocks {
        if block.header.block_number != expected_number {
            gap_detected = true;
            break;
        }
        expected_number += 1;
    }
    assert!(gap_detected, "Gap in chain should be detected");
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_empty_snapshot() {
    // Test that empty snapshot is handled correctly
    let blocks: Vec<crate::blockchain::Block> = vec![];

    // Empty snapshot should be considered valid (nothing to validate)
    let valid = blocks.is_empty() || {
        let mut expected_number = 0u64;
        let mut continuity_valid = true;
        for block in &blocks {
            if block.header.block_number != expected_number {
                continuity_valid = false;
                break;
            }
            expected_number += 1;
        }
        continuity_valid
    };
    assert!(valid, "Empty snapshot should be valid");
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_single_block() {
    // Test that a single block (genesis) passes
    let blocks = vec![create_test_block(0, vec![])];

    let mut expected_number = 0u64;
    let mut valid = true;
    for block in &blocks {
        if block.header.block_number != expected_number {
            valid = false;
            break;
        }
        expected_number += 1;
    }
    assert!(valid, "Single genesis block should pass");
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_wrong_start() {
    // Test that chain not starting at 0 is detected
    let blocks = vec![
        create_test_block(1, vec![Hash([0u8; 32])]), // Starts at 1, not 0
        create_test_block(2, vec![Hash([1u8; 32])]),
    ];

    let mut expected_number = 0u64;
    let mut wrong_start = false;
    for block in &blocks {
        if block.header.block_number != expected_number {
            wrong_start = true;
            break;
        }
        expected_number += 1;
    }
    assert!(wrong_start, "Chain not starting at 0 should be detected");
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_duplicate_blocks() {
    // Test that duplicate block numbers are detected
    let blocks = vec![
        create_test_block(0, vec![]),
        create_test_block(1, vec![Hash([0u8; 32])]),
        create_test_block(1, vec![Hash([0u8; 32])]), // Duplicate block 1
        create_test_block(2, vec![Hash([1u8; 32])]),
    ];

    let mut expected_number = 0u64;
    let mut duplicate_detected = false;
    for block in &blocks {
        if block.header.block_number != expected_number {
            duplicate_detected = true;
            break;
        }
        expected_number += 1;
    }
    assert!(
        duplicate_detected,
        "Duplicate block numbers should be detected"
    );
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_large_gap() {
    // Test detection of large gaps
    let blocks = vec![
        create_test_block(0, vec![]),
        create_test_block(1, vec![Hash([0u8; 32])]),
        create_test_block(1000, vec![Hash([99u8; 32])]), // Large gap
    ];

    let mut expected_number = 0u64;
    let mut gap_detected = false;
    for block in &blocks {
        if block.header.block_number != expected_number {
            gap_detected = true;
            break;
        }
        expected_number += 1;
    }
    assert!(gap_detected, "Large gap should be detected");
}

#[test]
#[allow(clippy::explicit_counter_loop)]
fn test_chain_continuity_out_of_order() {
    // Test that out-of-order blocks are detected
    let blocks = vec![
        create_test_block(0, vec![]),
        create_test_block(2, vec![Hash([1u8; 32])]), // Out of order
        create_test_block(1, vec![Hash([0u8; 32])]),
    ];

    let mut expected_number = 0u64;
    let mut out_of_order = false;
    for block in &blocks {
        if block.header.block_number != expected_number {
            out_of_order = true;
            break;
        }
        expected_number += 1;
    }
    assert!(out_of_order, "Out-of-order blocks should be detected");
}

#[test]
fn test_block_json_carries_cumulative_work() {
    let mut block = create_test_block(1, vec![Hash([0u8; 32])]);
    // Above 64 bits: the JSON value is a hex string, not a number.
    block.header.cumulative_work = (1u128 << 64) + 0xab;
    let json = block_to_json(&block, 0, &[]);
    assert_eq!(json["cumulativeWork"], "0x100000000000000ab");
}

/// The reply holds the block's own header values and its real size, signatures
/// included, not placeholders.
#[test]
fn test_block_json_reports_the_blocks_own_values() {
    let key = crate::pqc::PqAccount::new_dilithium3();
    let tx = Transaction::new(key.address(), Address([2u8; 20]), 1, 1, 0)
        .sign_pq(&key)
        .unwrap();
    let mut block = create_test_block(1, vec![Hash([0u8; 32])]);
    block.header.nonce = 0xabc;
    block.header.difficulty = 1234;
    block.header.state_root = Hash([7u8; 32]);
    block.header.base_fee_per_gas = 2_000_000_000;
    block.transactions = vec![tx];
    let size = bincode::serialize(&block).unwrap().len();
    assert!(size > 5_000, "an ML-DSA-65 transfer alone is over 5 KB");

    let json = block_to_json(&block, 0, &[]);
    assert_eq!(json["nonce"], "0x0000000000000abc");
    assert_eq!(json["difficulty"], "0x4d2");
    assert_eq!(json["stateRoot"], format!("0x{}", "07".repeat(32)));
    assert_eq!(json["size"], format!("0x{size:x}"));
    assert_eq!(json["gasLimit"], "0x1c9c380");
    // The base fee the block charged its transactions by, from the header
    assert_eq!(json["baseFeePerGas"], "0x77359400");
}

/// The Merkle root of the transaction hashes, which is what gRPC v2 returns and part
/// of what the proof of work covers.
#[test]
fn test_block_json_reports_the_merkle_root_of_the_transactions() {
    let mut block = create_test_block(1, vec![Hash([0u8; 32])]);
    for count in 0..4 {
        block.transactions = (0..count)
            .map(|nonce| Transaction::new(Address([1u8; 20]), Address([2u8; 20]), 1, 1, nonce))
            .collect();
        let hashes: Vec<Hash> = block.transactions.iter().map(|tx| tx.hash).collect();
        let root = crate::pow::calculate_transactions_root(&hashes);
        assert_eq!(
            block_to_json(&block, 0, &[])["transactionsRoot"],
            format!("0x{}", hex::encode(root)),
            "{count} transactions"
        );
    }
}

/// A block's gas is what its receipts say, in every method that reports it: an
/// ML-DSA-87 transfer uses 27,000, not 21,000. Without a receipt the surcharge is
/// still counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_gas_comes_from_the_receipts() {
    let dir = tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
    let genesis = create_test_block(0, vec![]);
    chain.add_block_unchecked(genesis.clone()).await.unwrap();
    let key = crate::pqc::PqAccount::new_ml_dsa_87();
    let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
    let mut tx = Transaction::new(key.address(), Address([9u8; 20]), 1, fee, 0)
        .with_chain_id(crate::types::DEFAULT_CHAIN_ID);
    tx.gas_limit = 50_000;
    tx.hash = tx.calculate_hash();
    let tx = tx.sign_pq(&key).unwrap();
    chain.set_balance(key.address(), 1 + fee).unwrap();
    let mut block = create_test_block(1, vec![genesis.hash]);
    block.transactions = vec![tx.clone()];
    block.header.cumulative_work = chain
        .expected_cumulative_work(
            &block.header.parent_hashes,
            block.header.stream_type,
            block.header.difficulty,
        )
        .unwrap();
    let block = crate::blockchain::Block::new(block.header, block.transactions);
    chain.add_block_unchecked(block.clone()).await.unwrap();
    assert_eq!(chain.get_tx_receipt(&tx.hash).unwrap().gas_used, 27_000);
    assert_eq!(Blockchain::new().tx_gas_used(&tx), 27_000);

    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let hash = format!("0x{}", hex::encode(block.hash));
    for (method, params) in [
        ("eth_getBlockByNumber", json!(["0x1", false])),
        ("eth_getBlockByHash", json!([hash, false])),
        ("irondag_getBlocksByStream", json!(["A", 1])),
    ] {
        let reply = call(&server, method, params).await.result.expect(method);
        let reply = if reply.is_array() { &reply[0] } else { &reply };
        assert_eq!(reply["hash"], hash.as_str(), "{method}");
        assert_eq!(reply["gasUsed"], "0x6978", "{method}");
    }
    let fees = call(&server, "eth_feeHistory", json!([1, "latest", []])).await;
    let ratio = fees.result.expect("fee history")["gasUsedRatio"][1].as_f64();
    let limit = crate::mining::STREAM_A_GAS_LIMIT as f64;
    assert_eq!(ratio, Some(27_000.0 / limit));
}

/// Parallel blocks can carry the same transaction, and it runs in one of them. The
/// other block's gas leaves its copy out, in the block and in a receipt's running total.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_gas_leaves_out_a_skipped_copy() {
    use crate::blockchain::{Block, BlockHeader};
    let dir = tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let mut chain = Blockchain::with_storage(db).unwrap();
    let genesis = create_test_block(0, vec![]);
    chain.add_block_unchecked(genesis.clone()).await.unwrap();
    let key = crate::pqc::PqAccount::new_ml_dsa_87();
    let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
    chain.set_balance(key.address(), 10 * fee).unwrap();
    let transfer = |nonce| {
        let mut tx = Transaction::new(key.address(), Address([9u8; 20]), 1, fee, nonce)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID);
        tx.gas_limit = 50_000;
        tx.hash = tx.calculate_hash();
        tx.sign_pq(&key).unwrap()
    };
    let (shared, next) = (transfer(0), transfer(1));
    let block = |chain: &Blockchain, parents, number, difficulty, txs| {
        let mut header = BlockHeader::new(
            parents,
            number,
            crate::types::StreamType::StreamA,
            difficulty,
            1_000_000_000,
        );
        header.cumulative_work = chain
            .expected_cumulative_work(&header.parent_hashes, header.stream_type, difficulty)
            .unwrap();
        Block::new(header, txs)
    };
    let x = block(&chain, vec![genesis.hash], 1, 10, vec![shared.clone()]);
    chain.add_block_unchecked(x.clone()).await.unwrap();
    let y = block(&chain, vec![genesis.hash], 1, 5, vec![shared, next.clone()]);
    chain.add_block_unchecked(y.clone()).await.unwrap();
    assert_eq!(chain.block_gas_used(&y), 0, "y is not applied yet");
    let z = block(&chain, vec![x.hash, y.hash], 2, 10, vec![]);
    chain.add_block_unchecked(z).await.unwrap();

    // x ran the shared transfer, y only the second one: 27,000 gas each.
    let chain = Arc::new(RwLock::new(chain));
    let server = RpcServer::without_auth(chain.clone());
    let hex = |hash: Hash| format!("0x{}", hex::encode(hash));
    for block in [&x, &y] {
        let params = json!([hex(block.hash), false]);
        let reply = call(&server, "eth_getBlockByHash", params).await;
        assert_eq!(reply.result.unwrap()["gasUsed"], "0x6978");
    }
    let params = json!([hex(next.hash)]);
    let receipt = call(&server, "eth_getTransactionReceipt", params).await;
    let receipt = receipt.result.unwrap();
    assert_eq!(receipt["blockHash"], hex(y.hash).as_str());
    assert_eq!(receipt["transactionIndex"], "0x1");
    assert_eq!(receipt["cumulativeGasUsed"], "0x6978");
}

/// Estimates include ML-DSA-87's signature surcharge, and read `input` as well
/// as `data`.
#[tokio::test]
async fn gas_estimates_include_the_signature_surcharge() {
    let surcharge = crate::blockchain::estimate_signature_surcharge();
    assert_eq!(surcharge, 6_000);
    let server = RpcServer::without_auth(create_test_blockchain());
    let to = "0x4444444444444444444444444444444444444444";
    let estimate = |call_obj: Value| {
        let server = &server;
        async move {
            let response = call(server, "eth_estimateGas", json!([call_obj])).await;
            let hex = response.result.unwrap();
            u64::from_str_radix(hex.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
        }
    };
    assert_eq!(estimate(json!({ "to": to })).await, 21_000 + surcharge);
    let with_input = estimate(json!({ "to": to, "input": "0x01020304" })).await;
    assert!(with_input > 21_000 + surcharge);
    assert_eq!(
        estimate(json!({ "to": to, "data": "0x01020304" })).await,
        with_input
    );
}

/// A contract that sets a storage slot and clears it, as a re-entrancy lock does, gets a
/// refund when it ends. It needs the full amount until then, so the estimate counts it.
#[tokio::test]
async fn a_gas_estimate_covers_the_gas_later_refunded() {
    // SSTORE 1 at slot 0, SSTORE 0 at slot 0.
    let (server, to) = server_with_contract("60016000556000600055");
    let call_obj = json!({ "to": to, "data": "0x01" });
    let estimate = call(&server, "eth_estimateGas", json!([call_obj])).await;
    let estimate = estimate.result.unwrap();
    let estimate = u64::from_str_radix(estimate.as_str().unwrap().trim_start_matches("0x"), 16);
    // A block gives the EVM what the signature check leaves.
    let gas = estimate.unwrap() - crate::blockchain::estimate_signature_surcharge();
    let call_obj = json!({ "to": to, "data": "0x01", "gas": format!("0x{gas:x}") });
    let ran = call(&server, "eth_call", json!([call_obj])).await;
    assert!(ran.error.is_none(), "{gas} gas: {:?}", ran.error);
}

/// Data that isn't hex is refused, as `eth_call` refuses it. The estimate used to be for
/// a call with no data.
#[tokio::test]
async fn a_gas_estimate_refuses_data_that_is_not_hex() {
    let (server, to) = server_with_contract("00");
    for data in ["0x0g", "0x123", "zz"] {
        for method in ["eth_call", "eth_estimateGas"] {
            let params = json!([{ "to": to, "data": data }]);
            let error = call(&server, method, params).await.error;
            assert_eq!(error.map(|e| e.code), Some(-32602), "{method} {data}");
        }
    }
}

/// A call field that isn't a string is refused by name, as Ethereum nodes do. It used to
/// be skipped, so a `value` sent as a JSON number ran the call with no value.
#[tokio::test]
async fn a_call_field_that_is_not_a_string_is_refused() {
    let (server, to) = server_with_contract("00");
    for (field, bad) in [
        ("from", json!(5)),
        ("to", json!(5)),
        ("value", json!(5)),
        ("gas", json!(50_000)),
        ("gasLimit", json!(50_000)),
        ("data", json!([1, 2])),
        ("input", json!(5)),
    ] {
        for method in ["eth_call", "eth_estimateGas"] {
            let mut call_obj = json!({ "to": to, "data": "0x01" });
            call_obj[field] = bad.clone();
            let error = call(&server, method, json!([call_obj])).await.error;
            let error = error.unwrap_or_else(|| panic!("{method} took {field} = {bad}"));
            assert_eq!(error.code, -32602, "{method} {field}");
            assert!(error.message.contains(field), "{method}: {}", error.message);
        }
    }

    // A null field is one left out.
    let call_obj = json!({ "to": to, "data": "0x01", "from": null, "value": null, "gas": null });
    let response = call(&server, "eth_call", json!([call_obj])).await;
    assert!(response.error.is_none(), "{:?}", response.error);
}

/// More gas than a u64 holds is the block limit, like any other amount above it. It used
/// to fall back to the default, less than the caller asked for.
#[tokio::test]
async fn a_huge_gas_limit_is_capped_at_the_block_limit() {
    // GAS, then return it as a 32-byte word.
    let (server, to) = server_with_contract("5a60005260206000f3");
    let mut left = Vec::new();
    for gas in ["0xffffffffffffffff", "0x10000000000000000"] {
        let call_obj = json!({ "to": to, "data": "0x01", "gas": gas });
        left.push(call(&server, "eth_call", json!([call_obj])).await.result);
    }
    assert!(left[0].is_some());
    assert_eq!(left[0], left[1]);
}

/// The bloom filter matches the one Ethereum's own libraries test with (the `ethbloom`
/// crate's vector: one address and one topic).
#[test]
fn the_logs_bloom_is_ethereums() {
    let address = hex::decode("ef2d6d194084c2de36e0dabfce45d046b37d1106").unwrap();
    let topic = "02c69be41d0b7e40352fc85be1cd65eb03d40ef8427a0ca4596b1ead9a00e9fc";
    let log = crate::evm::EvmLog {
        address: Address(address.try_into().unwrap()),
        topics: vec![hex::decode(topic).unwrap().try_into().unwrap()],
        data: vec![1, 2, 3],
    };
    assert_eq!(
        logs_bloom([&log]),
        "0x\
         0000000000000000000000000000000000000000100000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000202000000000000000000000000000000000000000000000800000000\
         1000000000000000000000000000000000000000000000000000001000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(logs_bloom([]), format!("0x{}", "0".repeat(512)));
}

/// One eth_getLogs call searches at most `MAX_LOG_BLOCKS` numbers, counted up to the
/// latest block, and a range that starts above it is empty.
#[test]
fn a_log_search_has_a_block_limit() {
    let latest = 1_000_000;
    let range = |from, to| log_range(from, to, latest).map_err(|e| e.code);
    assert_eq!(range(5, 5), Ok(5..6));
    assert_eq!(range(1, MAX_LOG_BLOCKS), Ok(1..MAX_LOG_BLOCKS + 1));
    assert_eq!(range(0, MAX_LOG_BLOCKS), Err(RPC_INVALID_PARAMS));
    assert_eq!(range(latest - 1, u64::MAX), Ok(latest - 1..latest + 1));
    assert_eq!(range(latest + 1, latest), Ok(0..0));
    assert_eq!(range(7, 6), Err(RPC_INVALID_PARAMS));
    assert_eq!(
        log_range(u64::MAX, u64::MAX, u64::MAX).map_err(|e| e.code),
        Ok(u64::MAX..u64::MAX)
    );
}

/// A search stops with an error once the logs it found would not fit in a reply, and
/// a filter that names fewer of them still answers.
#[tokio::test]
async fn a_log_search_stops_at_the_reply_limit() {
    use crate::storage::{key_prefix, make_key};
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
    let genesis = create_test_block(0, vec![]);
    chain.add_block_unchecked(genesis.clone()).await.unwrap();
    let key = crate::pqc::PqAccount::new_dilithium3();
    let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
    let tx = Transaction::new(key.address(), Address([9u8; 20]), 1, fee, 0)
        .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
        .sign_pq(&key)
        .unwrap();
    chain.set_balance(key.address(), 1 + fee).unwrap();
    let mut block = create_test_block(1, vec![genesis.hash]);
    block.header.cumulative_work = chain
        .expected_cumulative_work(
            &block.header.parent_hashes,
            block.header.stream_type,
            block.header.difficulty,
        )
        .unwrap();
    let block = crate::blockchain::Block::new(block.header, vec![tx.clone()]);
    let block_hash = format!("0x{}", hex::encode(block.hash));
    chain.add_block_unchecked(block).await.unwrap();
    // Two logs whose data, as hex, takes a little over half a reply each.
    let log = |address: u8| crate::evm::EvmLog {
        address: Address([address; 20]),
        topics: vec![],
        data: vec![0; RPC_MAX_RESPONSE_SIZE / 4],
    };
    let receipt = crate::blockchain::TxReceipt {
        success: true,
        gas_used: 21_000,
        effective_gas_price: crate::mining::BASE_FEE_INITIAL,
        logs: vec![log(1), log(2)],
        contract_address: None,
    };
    db.insert_raw(
        make_key(key_prefix::RECEIPT, &tx.hash.0),
        bincode::serialize(&receipt).unwrap(),
    )
    .unwrap();

    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let reply = call(&server, "eth_getLogs", json!([{ "fromBlock": "0x0" }])).await;
    assert_eq!(reply.error.expect("too large").code, -32000);
    let one = json!([{ "fromBlock": "0x0", "address": Address([2; 20]).to_string() }]);
    let reply = call(&server, "eth_getLogs", one).await;
    assert_eq!(reply.result.unwrap().as_array().unwrap().len(), 1);

    // The block and the receipt name both contracts in their bloom filter.
    let bloom = logs_bloom(&receipt.logs);
    for (method, params) in [
        ("eth_getBlockByNumber", json!(["0x1", false])),
        ("eth_getBlockByHash", json!([block_hash, false])),
        ("irondag_getBlocksByStream", json!(["A", 1])),
    ] {
        let reply = call(&server, method, params).await.result.expect(method);
        let reply = if reply.is_array() { &reply[0] } else { &reply };
        assert_eq!(reply["logsBloom"], bloom, "{method}");
    }
    // The receipt is over the reply limit with these logs, so skip the handler.
    let hash = format!("0x{}", hex::encode(tx.hash));
    let reply = server.eth_get_transaction_receipt(Some(json!([hash])));
    assert_eq!(reply.await.unwrap()["logsBloom"], bloom);
}

/// A receipt comes from one moment of the chain. Here a block is undone as soon as the
/// reader lets go of the chain lock: the failed transaction must not turn into one that
/// succeeded because its stored receipt is gone.
#[tokio::test]
async fn a_receipt_is_read_in_one_go() {
    use crate::storage::{key_prefix, make_key};
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
    let genesis = create_test_block(0, vec![]);
    chain.add_block_unchecked(genesis.clone()).await.unwrap();
    let key = crate::pqc::PqAccount::new_dilithium3();
    let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
    let tx = Transaction::new(key.address(), Address([9u8; 20]), 1, fee, 0)
        .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
        .sign_pq(&key)
        .unwrap();
    chain.set_balance(key.address(), 1 + fee).unwrap();
    let mut block = create_test_block(1, vec![genesis.hash]);
    block.header.cumulative_work = chain
        .expected_cumulative_work(
            &block.header.parent_hashes,
            block.header.stream_type,
            block.header.difficulty,
        )
        .unwrap();
    let block = crate::blockchain::Block::new(block.header, vec![tx.clone()]);
    let block_hash = block.hash;
    chain.add_block_unchecked(block).await.unwrap();
    let receipt = crate::blockchain::TxReceipt {
        success: false,
        gas_used: 21_000,
        effective_gas_price: crate::mining::BASE_FEE_INITIAL,
        logs: vec![],
        contract_address: None,
    };
    db.insert_raw(
        make_key(key_prefix::RECEIPT, &tx.hash.0),
        bincode::serialize(&receipt).unwrap(),
    )
    .unwrap();

    let chain = Arc::new(RwLock::new(chain));
    let server = RpcServer::without_auth(chain.clone());
    let params = Some(json!([format!("0x{}", hex::encode(tx.hash))]));
    // The lock is fair: first the reader waits for it, then the undo.
    let held = chain.write().await;
    let mut reader = Box::pin(server.eth_get_transaction_receipt(params.clone()));
    assert!(futures::poll!(reader.as_mut()).is_pending());
    let undo = tokio::spawn({
        let chain = chain.clone();
        async move { chain.write().await.undo_block(&block_hash).await }
    });
    tokio::task::yield_now().await;
    drop(held);

    let receipt = reader.await.unwrap();
    assert_eq!(receipt["status"], "0x0");
    assert_eq!(receipt["gasUsed"], "0x5208");
    undo.await.unwrap().unwrap();
    let gone = server.eth_get_transaction_receipt(params).await.unwrap();
    assert_eq!(gone, Value::Null);
}

// =========================================================================
// Snapshot methods stay inside the snapshots folder
// =========================================================================

const SNAPSHOT_CONTRACT: Address = Address([0xc0; 20]);

/// A stored chain with one block and one contract, so createSnapshot has something
/// to save. The contract has no balance and no nonce.
async fn snapshot_server(dir: &std::path::Path) -> RpcServer {
    std::fs::create_dir_all(dir).unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.join("chain.db")).unwrap());
    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
    chain
        .add_block_unchecked(create_test_block(0, vec![]))
        .await
        .unwrap();
    let store = crate::storage::StateStore::new(&db);
    store
        .put_contract_code(&SNAPSHOT_CONTRACT, vec![0x60, 0x00])
        .unwrap();
    store
        .put_contract_storage(&SNAPSHOT_CONTRACT, &[1u8; 32], &[2u8; 32])
        .unwrap();
    let mut server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    server.snapshot_dir = dir.to_path_buf();
    server
}

/// Reading and writing a snapshot file can take seconds, so it runs on a blocking
/// thread. Here the only blocking thread is busy: a call that waits for it leaves the
/// server's own thread free, and one that does the work itself returns at once.
#[test]
fn snapshot_files_are_not_handled_on_a_server_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let server = snapshot_server(dir.path()).await;
        let (release, busy) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || busy.recv());
        let mut create = Box::pin(server.irondag_create_snapshot(None));
        assert!(futures::poll!(create.as_mut()).is_pending());
        release.send(()).unwrap();
        let created = create.await.unwrap();

        let (release, busy) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || busy.recv());
        let params = json!({ "filename": created["filename"] });
        let mut info = Box::pin(server.irondag_get_snapshot_info(Some(params)));
        assert!(futures::poll!(info.as_mut()).is_pending());
        release.send(()).unwrap();
        let info = info.await.unwrap();
        assert_eq!(info["metadata"]["blockHash"], created["blockHash"]);
    });
}

/// With two blocks at number 1 the chain holds three blocks, so the old answer
/// for `latest` (the block count less one) named block 2, which does not exist.
/// `latest` is the applied tip, for both methods that resolve it.
#[tokio::test]
async fn latest_is_the_tip_not_the_block_count() {
    use crate::consensus::order::{CanonicalDag, DagNode};
    // Each header declares the work its block adds to its parents', as the chain checks.
    let mut dag = CanonicalDag::default();
    let mut built = |mut block: crate::blockchain::Block| {
        let (_, node) = DagNode::of(&block);
        block.header.cumulative_work = dag.work_for(&node);
        block.hash = block.calculate_hash();
        dag.insert(block.hash, node);
        block
    };
    let blockchain = create_test_blockchain();
    let genesis = built(create_test_block(0, vec![]));
    let light = built(create_test_block(1, vec![genesis.hash]));
    let mut heavy = create_test_block(1, vec![genesis.hash]);
    heavy.header.difficulty = 64;
    let heavy = built(heavy);
    {
        let mut chain = blockchain.write().await;
        for block in [genesis, light, heavy.clone()] {
            chain.add_block_unchecked(block).await.unwrap();
        }
        assert_eq!(chain.get_block_count(), 3);
        assert!(chain.get_block_by_number(2).is_none());
        let latest = block_for_param(&chain, "latest").unwrap().unwrap();
        assert_eq!(latest.hash, heavy.hash);
    }
    let server = RpcServer::without_auth(blockchain);
    let count = call(
        &server,
        "eth_getBlockTransactionCountByNumber",
        json!(["latest"]),
    )
    .await;
    assert_eq!(count.result, Some(json!("0x0")));
    let block = call(&server, "eth_getBlockByNumber", json!(["latest", false])).await;
    assert_eq!(block.result.unwrap()["hash"], json!(heavy.hash.to_string()));
}

/// An unknown method is refused in the words Ethereum nodes use. ethers.js looks for them:
/// without `eth_newFilter` it then polls `eth_getLogs` for a contract's events.
#[tokio::test]
async fn an_unknown_method_is_refused_in_ethereums_words() {
    let server = RpcServer::without_auth(create_test_blockchain());
    let reply = call(&server, "eth_newFilter", json!([{}])).await;
    let error = reply.error.expect("unknown method");
    assert_eq!(error.code, RPC_METHOD_NOT_FOUND);
    let words = "the method eth_newFilter does not exist/is not available";
    assert_eq!(error.message, words);
}

/// The dashboard counts a stream's blocks in the sample, and as mined only the blocks
/// that pay this node's address. The rate comes from the time the sample spans, and
/// the block times are the mining constants.
#[tokio::test(flavor = "multi_thread")]
async fn the_mining_dashboard_counts_this_nodes_blocks() {
    use crate::consensus::order::{CanonicalDag, DagNode};
    use crate::types::StreamType;
    let ours = Address([0xaa; 20]);
    let theirs = Address([0xbb; 20]);
    let mut dag = CanonicalDag::default();
    let mut built = |mut block: crate::blockchain::Block| {
        let (_, node) = DagNode::of(&block);
        block.header.cumulative_work = dag.work_for(&node);
        block.hash = block.calculate_hash();
        dag.insert(block.hash, node);
        block
    };
    let blockchain = create_test_blockchain();
    {
        let mut chain = blockchain.write().await;
        // Ten minutes ago: the chain refuses blocks that are too old.
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 600;
        let mut genesis = create_test_block(0, vec![]);
        genesis.header.timestamp = start;
        let mut parent = built(genesis);
        chain.add_block_unchecked(parent.clone()).await.unwrap();
        // Blocks 1 to 6, 60 s apart: A by us, B by us, then A, B, A, B by the other miner.
        for number in 1..=6u64 {
            let mut block = create_test_block(number, vec![parent.hash]);
            block.header.timestamp = start + number * 60;
            block.header.stream_type = if number % 2 == 1 {
                StreamType::StreamA
            } else {
                StreamType::StreamB
            };
            block.header.coinbase = if number <= 2 { ours } else { theirs };
            parent = built(block);
            chain.add_block_unchecked(parent.clone()).await.unwrap();
        }
    }
    let mut server = RpcServer::without_auth(blockchain);
    server.miner_address = ours;
    let dashboard = call(&server, "irondag_getMiningDashboard", json!([])).await;
    let dashboard = dashboard.result.unwrap();
    assert_eq!(dashboard["recent_sample_size"], json!(7));
    assert_eq!(dashboard["sample_span_seconds"], json!(360));
    let a = &dashboard["streams"]["stream_a"];
    let b = &dashboard["streams"]["stream_b"];
    assert_eq!(a["blocks_in_sample"], json!(4)); // genesis is a Stream A block
    assert_eq!(a["blocks_mined"], json!(1));
    assert_eq!(b["blocks_in_sample"], json!(3));
    assert_eq!(b["blocks_mined"], json!(1));
    assert_eq!(a["hashrate_estimate_blocks_per_hour"], json!(40.0));
    assert_eq!(a["block_time_seconds"], json!(10.0));
    assert_eq!(b["block_time_seconds"], json!(5.0));
    let reward_b = crate::mining::get_block_reward(2, StreamType::StreamB);
    assert_eq!(b["earnings"], json!(format!("0x{:x}", reward_b)));
    let stats = call(&server, "irondag_getDagStats", json!([])).await;
    let issued = 3 * crate::mining::STREAM_A_REWARD + 3 * crate::mining::STREAM_B_REWARD;
    assert_eq!(
        stats.result.unwrap()["coins_issued"],
        json!(format!("0x{:x}", issued))
    );

    // A node that does not mine has mined nothing, whatever the blocks pay.
    server.miner_address = Address::zero();
    let dashboard = call(&server, "irondag_getMiningDashboard", json!([])).await;
    let dashboard = dashboard.result.unwrap();
    assert_eq!(dashboard["streams"]["stream_a"]["blocks_mined"], json!(0));
    assert_eq!(dashboard["miner_address"], Value::Null);
}

async fn call(server: &RpcServer, method: &str, params: Value) -> JsonRpcResponse {
    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params: Some(params),
        id: Some(json!(1)),
    };
    server.handle_request(request, None, None).await
}

/// A call waits its turn for the chain lock: a writer that asks after it gets the lock
/// after it. Trying again now and then would let every later writer go first.
#[tokio::test]
async fn a_call_gets_the_chain_lock_before_a_later_writer() {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let server = RpcServer::without_auth(chain.clone());
    let first_writer = chain.clone().write_owned().await;

    let waiting = tokio::spawn(async move { call(&server, "eth_gasPrice", json!([])).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let later_writer = tokio::spawn(async move {
        let _guard = chain.write().await;
        std::future::pending::<()>().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    drop(first_writer);
    let reply = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the later writer went first")
        .unwrap();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    later_writer.abort();
}

/// Ethereum's two send methods can never work here, so whatever they are given they
/// name the method that does.
#[tokio::test]
async fn ethereum_send_methods_point_to_the_irondag_one() {
    let server = RpcServer::without_auth(create_test_blockchain());
    for (method, params) in [
        ("eth_sendRawTransaction", json!(["0xf86c"])),
        ("eth_sendRawTransaction", json!([])),
        (
            "eth_sendTransaction",
            json!([{"from": "0x01", "value": "0x1"}]),
        ),
        (
            "eth_sendTransaction",
            json!([{"from": "0x01", "r": "0x1", "s": "0x1", "v": 27}]),
        ),
    ] {
        let error = call(&server, method, params).await.error.unwrap();
        assert_eq!(error.code, RPC_INVALID_TX, "{method}");
        assert!(
            error.message.contains("irondag_sendRawTransaction"),
            "{method}: {}",
            error.message
        );
    }
}

/// After a restart the chain's account cache holds only the accounts touched
/// since, so account reads must load the others from the database. They used to
/// answer 0 for every untouched account, and the send methods refused its
/// transactions for a zero balance.
#[tokio::test]
async fn account_reads_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let address = Address([7u8; 20]);
    {
        let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
        let mut chain = Blockchain::with_storage(db).unwrap();
        chain.set_balance(address, 5_000).unwrap();
        chain.set_nonce(address, 3).unwrap();
    }
    // Retry briefly in case another clone of the handle is still being dropped.
    let mut db = None;
    for _ in 0..100 {
        if let Ok(opened) = crate::storage::Database::open(dir.path().join("db")) {
            db = Some(opened);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let chain = Blockchain::with_storage(Arc::new(db.expect("reopen the database"))).unwrap();
    let server = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
    let hex_address = format!("0x{}", hex::encode(address.0));

    let balance = call(&server, "eth_getBalance", json!([hex_address, "latest"])).await;
    assert_eq!(balance.result, Some(json!("0x1388")), "{:?}", balance.error);
    let nonce = call(
        &server,
        "eth_getTransactionCount",
        json!([hex_address, "latest"]),
    )
    .await;
    assert_eq!(nonce.result, Some(json!("0x3")), "{:?}", nonce.error);
}

/// irondag_sendRawTransaction gossips the transaction. It used to only queue it
/// locally, so it reached a block only if this node mined one.
#[tokio::test]
async fn irondag_send_raw_transaction_broadcasts() {
    let key = crate::pqc::PqAccount::new_dilithium3();
    let gas_limit = 21_000u64;
    let fee = gas_limit as u128 * crate::blockchain::MIN_BASE_FEE_PER_GAS;
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    chain
        .write()
        .await
        .set_balance(key.address(), 1_000 + fee)
        .unwrap();
    let tx = Transaction::with_data(
        key.address(),
        Address([2u8; 20]),
        1_000,
        fee,
        0,
        vec![],
        gas_limit,
    )
    .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
    .sign_pq(&key)
    .unwrap();

    let network = Arc::new(crate::network::NetworkManager::new(
        chain.clone(),
        "127.0.0.1:0".parse().unwrap(),
    ));
    let mut server = RpcServer::without_auth(chain.clone());
    server.set_mining_manager(Arc::new(crate::mining::MiningManager::new(
        chain,
        Address([9u8; 20]),
    )));
    server.set_network_manager(network.clone());

    let sent = call(
        &server,
        "irondag_sendRawTransaction",
        json!([serde_json::to_value(&tx).unwrap()]),
    )
    .await;
    assert!(sent.error.is_none(), "{:?}", sent.error);
    assert!(network.has_seen_transaction(&tx.hash).await);
}

/// A transaction's amounts may come as strings, for values a JSON number cannot
/// hold. Numbers still work, and a malformed string is refused.
#[test]
fn raw_transaction_amounts_may_be_strings() {
    let big = u128::from(u64::MAX) * 3;
    let mut tx = Transaction::new(Address([1u8; 20]), Address([2u8; 20]), big, 21, 0);
    tx.hash = tx.calculate_hash();
    // A JSON number cannot hold `big`, so build the object with 0 and put the
    // amount in as the string a wallet sends.
    let mut object = serde_json::to_value(Transaction {
        value: 0,
        ..tx.clone()
    })
    .unwrap();
    object["value"] = json!(format!("0x{big:x}"));
    object["fee"] = json!("21");
    let parsed = transaction_from_json(&object).unwrap();
    assert_eq!((parsed.value, parsed.fee), (big, 21));
    assert_eq!(parsed.calculate_hash(), tx.hash);

    let small = Transaction::new(Address([1u8; 20]), Address([2u8; 20]), 5, 21, 0);
    let parsed = transaction_from_json(&serde_json::to_value(&small).unwrap()).unwrap();
    assert_eq!((parsed.value, parsed.fee), (5, 21));

    for bad in ["0x", "0xzz", "-1", "1.5", ""] {
        object["value"] = json!(bad);
        assert!(
            transaction_from_json(&object).is_err(),
            "{bad:?} was accepted"
        );
    }
}

#[test]
fn test_snapshot_file_names() {
    assert!(snapshot_file_name("snapshot_block_12_time_1700000000.snapshot").is_ok());
    for bad in [
        "",
        ".snapshot",
        "..snapshot",
        "x.txt",
        "../x.snapshot",
        "..\\x.snapshot",
        "a/b.snapshot",
        "daily/../../x.snapshot",
        "/etc/x.snapshot",
        "C:\\x.snapshot",
        "C:x.snapshot",
        "%2e%2e%2fx.snapshot",
        "x.snapshot\0",
        "x y.snapshot",
    ] {
        assert!(snapshot_file_name(bad).is_err(), "{bad:?} was accepted");
    }
    assert!(snapshot_file_name(&format!("{}.snapshot", "a".repeat(200))).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_snapshot_methods_refuse_a_directory() {
    let dir = tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    let server = snapshot_server(&dir.path().join("snapshots")).await;

    for method in ["irondag_createSnapshot", "irondag_listSnapshots"] {
        let response = call(
            &server,
            method,
            json!({"directory": elsewhere.to_string_lossy()}),
        )
        .await;
        let error = response.error.expect("directory must be refused");
        assert_eq!(
            error.code, RPC_INVALID_PARAMS,
            "{method}: {}",
            error.message
        );
    }
    assert!(
        !elsewhere.exists(),
        "a folder was created outside the snapshots folder"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_snapshot_info_opens_only_snapshot_names() {
    let dir = tempdir().unwrap();
    let server = snapshot_server(&dir.path().join("snapshots")).await;
    // A real snapshot outside the folder: refused by path all the same.
    let outside = snapshot_server(dir.path()).await;
    let made = call(&outside, "irondag_createSnapshot", json!({})).await;
    let name = made.result.expect("snapshot created")["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let absolute = dir.path().join(&name);

    for key in ["filename", "path"] {
        for bad in [
            absolute.to_string_lossy().to_string(),
            format!("../{name}"),
            "../Cargo.toml".to_string(),
            "Cargo.toml".to_string(),
        ] {
            let response = call(&server, "irondag_getSnapshotInfo", json!({ key: bad })).await;
            let error = response.error.expect("path must be refused");
            assert_eq!(
                error.code, RPC_INVALID_PARAMS,
                "{key}={bad}: {}",
                error.message
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_snapshot_create_list_and_info() {
    let dir = tempdir().unwrap();
    let folder = dir.path().join("snapshots");
    let server = snapshot_server(&folder).await;

    let made = call(&server, "irondag_createSnapshot", json!({})).await;
    let made = made.result.expect("snapshot created");
    let name = made["filename"].as_str().unwrap().to_string();
    assert!(folder.join(&name).is_file());

    // The file holds the contract's code and storage, not only balances.
    let saved = crate::storage::BlockchainSnapshot::load_from_file(folder.join(&name)).unwrap();
    let contract = saved
        .accounts
        .iter()
        .find(|account| account.address == SNAPSHOT_CONTRACT)
        .expect("contract in the snapshot");
    assert_eq!(contract.code, Some(vec![0x60, 0x00]));
    assert_eq!(saved.storage.len(), 1);
    assert_eq!(saved.storage[0].address, SNAPSHOT_CONTRACT);
    assert_eq!(saved.storage[0].key, [1u8; 32]);
    assert_eq!(saved.storage[0].value, vec![2u8; 32]);

    let listed = call(&server, "irondag_listSnapshots", json!({})).await;
    let listed = listed.result.expect("snapshots listed");
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["snapshots"][0]["filename"], name.as_str());

    // `filename`, and the old `path` key with a bare file name, both work.
    for key in ["filename", "path"] {
        let info = call(
            &server,
            "irondag_getSnapshotInfo",
            json!({ key: name.clone() }),
        )
        .await;
        let info = info
            .result
            .unwrap_or_else(|| panic!("{key}: {:?}", info.error));
        assert_eq!(info["metadata"]["blockNumber"], made["blockNumber"]);
    }
}

/// gasPrice is the fee per unit of gas, not the transaction's total fee.
#[test]
fn transaction_json_gives_the_price_per_unit_of_gas() {
    let mut tx = Transaction::new(Address([1u8; 20]), Address([2u8; 20]), 5, 42_000_000, 0);
    tx.gas_limit = 21_000;
    let stream = crate::types::StreamType::StreamA;
    let header = crate::blockchain::BlockHeader::new(vec![], 7, stream, 4, 1);
    let block = Block::new(header, vec![]);
    let json = tx_to_json(&tx, &block, 0);
    assert_eq!(json["gasPrice"], json!("0x7d0"));
    assert_eq!(json["gas"], json!("0x5208"));
    tx.gas_limit = 0;
    assert_eq!(
        tx_to_json(&tx, &block, 0)["gasPrice"],
        json!(format!("0x{:x}", 42_000_000u128))
    );
}
