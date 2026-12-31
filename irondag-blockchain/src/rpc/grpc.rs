//! gRPC Server Implementation (Tonic)
//!
//! High-performance RPC server using gRPC protocol
//! Supports HTTP/2, binary protobuf, and streaming.
//! Auth and client IP from metadata are passed to RPC for same policy as JSON-RPC.

use crate::rpc::RpcServer;
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tracing::info;

/// Extract API key and client IP from gRPC request for auth and per-IP rate limiting.
fn auth_from_request<T>(req: &Request<T>) -> (Option<String>, Option<std::net::IpAddr>) {
    let api_key = req
        .metadata()
        .get("x-api-key")
        .or_else(|| req.metadata().get("api-key"))
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let ip = req.remote_addr().map(|a| a.ip());
    (api_key, ip)
}

/// The gRPC status for a JSON-RPC error, so a gRPC client sees the same refusal a
/// JSON-RPC client does.
fn rpc_status(error: &crate::rpc::JsonRpcError) -> Status {
    use crate::rpc::{
        RPC_BLOCK_NOT_FOUND, RPC_EXECUTION_REVERTED, RPC_INVALID_ADDRESS, RPC_INVALID_PARAMS,
        RPC_INVALID_REQUEST, RPC_INVALID_TX, RPC_METHOD_NOT_FOUND, RPC_RATE_LIMITED,
        RPC_RESOURCE_UNAVAILABLE, RPC_TX_NOT_FOUND, RPC_UNAUTHORIZED,
    };
    let message = error.message.clone();
    match error.code {
        RPC_UNAUTHORIZED => Status::unauthenticated(message),
        RPC_INVALID_PARAMS | RPC_INVALID_ADDRESS | RPC_INVALID_TX | RPC_INVALID_REQUEST => {
            Status::invalid_argument(message)
        }
        RPC_METHOD_NOT_FOUND => Status::unimplemented(message),
        RPC_BLOCK_NOT_FOUND | RPC_TX_NOT_FOUND => Status::not_found(message),
        RPC_RATE_LIMITED => Status::resource_exhausted(message),
        RPC_RESOURCE_UNAVAILABLE => Status::unavailable(message),
        // A gRPC status has no field for the contract's data, so the message carries it.
        RPC_EXECUTION_REVERTED => {
            let data = error.data.as_ref().and_then(|data| data.as_str());
            Status::failed_precondition(format!("{message}: {}", data.unwrap_or("0x")))
        }
        _ => Status::internal(message),
    }
}

/// The JSON-RPC call object of a gRPC call, without the fields the caller left empty.
fn call_object(call: TransactionCall) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (key, value) in [
        ("from", call.from),
        ("to", call.to),
        ("value", call.value),
        ("data", call.data),
        ("gasPrice", call.gas_price),
    ] {
        if !value.is_empty() {
            object.insert(key.to_string(), value.into());
        }
    }
    if call.gas_limit > 0 {
        let gas = format!("0x{:x}", call.gas_limit);
        object.insert("gas".to_string(), gas.into());
    }
    object.into()
}

/// A JSON-RPC string result, or its error as a gRPC status. These methods used to
/// answer "0x0" or "0x" whatever went wrong, so a refused call (no API key, a bad
/// address, a rate limit) looked like a real zero.
#[allow(clippy::result_large_err)]
fn string_result(response: crate::rpc::JsonRpcResponse) -> Result<String, Status> {
    match (response.result, response.error) {
        (_, Some(error)) => Err(rpc_status(&error)),
        (Some(serde_json::Value::String(value)), None) => Ok(value),
        (other, None) => Err(Status::internal(format!(
            "unexpected JSON-RPC result: {:?}",
            other
        ))),
    }
}

// Include generated protobuf code
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/irondag.rpc.rs"));
}

use proto::blockchain_service_server::{BlockchainService, BlockchainServiceServer};
use proto::*;

/// gRPC service implementation
pub struct BlockchainServiceImpl {
    rpc_server: Arc<RpcServer>,
}

impl BlockchainServiceImpl {
    pub fn new(rpc_server: Arc<RpcServer>) -> Self {
        Self { rpc_server }
    }
}

#[tonic::async_trait]
impl BlockchainService for BlockchainServiceImpl {
    async fn get_block_number(
        &self,
        request: Request<GetBlockNumberRequest>,
    ) -> Result<Response<GetBlockNumberResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_blockNumber".to_string(),
            params: None,
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let block_number = string_result(json_response)?;

        Ok(Response::new(GetBlockNumberResponse { block_number }))
    }

    async fn get_balance(
        &self,
        request: Request<GetBalanceRequest>,
    ) -> Result<Response<GetBalanceResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let address = req.address;
        let block_number = if req.block_number.is_empty() {
            "latest".to_string()
        } else {
            req.block_number
        };

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getBalance".to_string(),
            params: Some(serde_json::json!([address, block_number])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let balance = string_result(json_response)?;

        Ok(Response::new(GetBalanceResponse { balance }))
    }

    async fn get_transaction_count(
        &self,
        request: Request<GetTransactionCountRequest>,
    ) -> Result<Response<GetTransactionCountResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let address = req.address;
        let block_number = if req.block_number.is_empty() {
            "latest".to_string()
        } else {
            req.block_number
        };

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getTransactionCount".to_string(),
            params: Some(serde_json::json!([address, block_number])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let count = string_result(json_response)?;

        Ok(Response::new(GetTransactionCountResponse { count }))
    }

    async fn send_raw_transaction(
        &self,
        request: Request<SendRawTransactionRequest>,
    ) -> Result<Response<SendRawTransactionResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let raw_tx = req.raw_transaction;

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_sendRawTransaction".to_string(),
            params: Some(serde_json::json!([raw_tx])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let tx_hash = json_response
            .result
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .ok_or_else(|| {
                json_response
                    .error
                    .as_ref()
                    .map(rpc_status)
                    .unwrap_or_else(|| Status::internal("Unknown error"))
            })?;

        Ok(Response::new(SendRawTransactionResponse {
            transaction_hash: tx_hash,
        }))
    }

    async fn get_dag_stats(
        &self,
        request: Request<GetDagStatsRequest>,
    ) -> Result<Response<GetDagStatsResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "irondag_getDagStats".to_string(),
            params: None,
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        if let Some(error) = &json_response.error {
            return Err(rpc_status(error));
        }
        let stats_json = json_response
            .result
            .ok_or_else(|| Status::internal("Failed to get DAG stats".to_string()))?;

        let stats = serde_json::from_value::<serde_json::Value>(stats_json)
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(GetDagStatsResponse {
            total_blocks: stats["total_blocks"].as_u64().unwrap_or(0),
            blue_blocks: stats["blue_blocks"].as_u64().unwrap_or(0),
            red_blocks: stats["red_blocks"].as_u64().unwrap_or(0),
            total_transactions: stats["total_transactions"].as_u64().unwrap_or(0),
            total_size_bytes: stats["total_size_bytes"].as_u64().unwrap_or(0),
            avg_block_size: stats["avg_block_size"].as_u64().unwrap_or(0),
            // A decimal number, rounded down as in gRPC v2
            avg_txs_per_block: stats["avg_txs_per_block"].as_f64().unwrap_or(0.0) as u64,
        }))
    }

    async fn get_peer_count(
        &self,
        request: Request<GetPeerCountRequest>,
    ) -> Result<Response<GetPeerCountResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "net_peerCount".to_string(),
            params: None,
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let peer_count_str = string_result(json_response)?;

        // Parse hex string to u32
        let peer_count = u32::from_str_radix(peer_count_str.trim_start_matches("0x"), 16)
            .map_err(|e| Status::internal(format!("bad peer count {}: {}", peer_count_str, e)))?;

        Ok(Response::new(GetPeerCountResponse { peer_count }))
    }

    async fn get_block_by_number(
        &self,
        request: Request<GetBlockByNumberRequest>,
    ) -> Result<Response<GetBlockByNumberResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let block_number = if req.block_number.is_empty() {
            "latest".to_string()
        } else {
            req.block_number
        };
        let include_txs = req.include_transactions;

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getBlockByNumber".to_string(),
            params: Some(serde_json::json!([block_number, include_txs])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let block_json = json_response.result.ok_or_else(|| {
            json_response
                .error
                .as_ref()
                .map(rpc_status)
                .unwrap_or_else(|| Status::internal("Block not found"))
        })?;

        // Handle null result (block not found)
        if block_json.is_null() {
            return Ok(Response::new(GetBlockByNumberResponse { block: None }));
        }

        let block = map_block_from_json(&block_json)?;

        Ok(Response::new(GetBlockByNumberResponse {
            block: Some(block),
        }))
    }

    async fn get_block_by_hash(
        &self,
        request: Request<GetBlockByHashRequest>,
    ) -> Result<Response<GetBlockByHashResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let hash = req.hash;
        let include_txs = req.include_transactions;

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getBlockByHash".to_string(),
            params: Some(serde_json::json!([hash, include_txs])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let block_json = json_response.result.ok_or_else(|| {
            json_response
                .error
                .as_ref()
                .map(rpc_status)
                .unwrap_or_else(|| Status::internal("Block not found"))
        })?;

        // Handle null result (block not found)
        if block_json.is_null() {
            return Ok(Response::new(GetBlockByHashResponse { block: None }));
        }

        let block = map_block_from_json(&block_json)?;

        Ok(Response::new(GetBlockByHashResponse { block: Some(block) }))
    }

    async fn get_transaction_by_hash(
        &self,
        request: Request<GetTransactionByHashRequest>,
    ) -> Result<Response<GetTransactionByHashResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let hash = req.hash;

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getTransactionByHash".to_string(),
            params: Some(serde_json::json!([hash])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let tx_json = json_response.result.ok_or_else(|| {
            json_response
                .error
                .as_ref()
                .map(rpc_status)
                .unwrap_or_else(|| Status::internal("Transaction not found"))
        })?;

        // Handle null result (transaction not found)
        if tx_json.is_null() {
            return Ok(Response::new(GetTransactionByHashResponse {
                transaction: None,
            }));
        }

        let transaction = map_transaction_from_json(&tx_json)?;

        Ok(Response::new(GetTransactionByHashResponse {
            transaction: Some(transaction),
        }))
    }

    async fn get_transaction_receipt(
        &self,
        request: Request<GetTransactionReceiptRequest>,
    ) -> Result<Response<GetTransactionReceiptResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let hash = req.hash;

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getTransactionReceipt".to_string(),
            params: Some(serde_json::json!([hash])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let receipt_json = json_response.result.ok_or_else(|| {
            json_response
                .error
                .as_ref()
                .map(rpc_status)
                .unwrap_or_else(|| Status::internal("Transaction receipt not found"))
        })?;

        // Handle null result (receipt not found)
        if receipt_json.is_null() {
            return Ok(Response::new(GetTransactionReceiptResponse {
                receipt: None,
            }));
        }

        let receipt = map_receipt_from_json(&receipt_json)?;

        Ok(Response::new(GetTransactionReceiptResponse {
            receipt: Some(receipt),
        }))
    }

    async fn get_gas_price(
        &self,
        request: Request<GetGasPriceRequest>,
    ) -> Result<Response<GetGasPriceResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_gasPrice".to_string(),
            params: None,
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let gas_price = string_result(json_response)?;

        Ok(Response::new(GetGasPriceResponse { gas_price }))
    }

    async fn call(&self, request: Request<CallRequest>) -> Result<Response<CallResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let call = req
            .call
            .ok_or_else(|| Status::invalid_argument("Missing call object"))?;
        let block_number = if req.block_number.is_empty() {
            "latest".to_string()
        } else {
            req.block_number
        };

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_call".to_string(),
            params: Some(serde_json::json!([call_object(call), block_number])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let result = json_response
            .result
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .ok_or_else(|| {
                json_response
                    .error
                    .as_ref()
                    .map(rpc_status)
                    .unwrap_or_else(|| Status::internal("Call failed"))
            })?;

        Ok(Response::new(CallResponse { result }))
    }

    async fn estimate_gas(
        &self,
        request: Request<EstimateGasRequest>,
    ) -> Result<Response<EstimateGasResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let call = req
            .call
            .ok_or_else(|| Status::invalid_argument("Missing call object"))?;

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_estimateGas".to_string(),
            params: Some(serde_json::json!([call_object(call)])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let gas_estimate = json_response
            .result
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .ok_or_else(|| {
                json_response
                    .error
                    .as_ref()
                    .map(rpc_status)
                    .unwrap_or_else(|| Status::internal("Gas estimation failed"))
            })?;

        Ok(Response::new(EstimateGasResponse { gas_estimate }))
    }

    async fn get_code(
        &self,
        request: Request<GetCodeRequest>,
    ) -> Result<Response<GetCodeResponse>, Status> {
        let (api_key, client_ip) = auth_from_request(&request);
        let req = request.into_inner();
        let address = req.address;
        let block_number = if req.block_number.is_empty() {
            "latest".to_string()
        } else {
            req.block_number
        };

        let json_request = crate::rpc::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getCode".to_string(),
            params: Some(serde_json::json!([address, block_number])),
            id: Some(serde_json::Value::Number(1.into())),
        };

        let json_response = self
            .rpc_server
            .handle_request(json_request, api_key.as_deref(), client_ip)
            .await;

        let code = string_result(json_response)?;

        Ok(Response::new(GetCodeResponse { code }))
    }
}

/// Helper function to map JSON block to proto Block
#[allow(clippy::result_large_err)]
fn map_block_from_json(json: &serde_json::Value) -> Result<Block, Status> {
    let hash = json["hash"].as_str().unwrap_or("").to_string();
    let parent_hash = json["parentHash"].as_str().unwrap_or("").to_string();
    let parent_hashes = json["parentHashes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let block_number = json["number"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let timestamp = json["timestamp"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let difficulty = json["difficulty"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let nonce = json["nonce"].as_str().unwrap_or("0x0").to_string();
    let transactions_root = json["transactionsRoot"].as_str().unwrap_or("").to_string();
    let stream_type = match json["streamType"].as_str() {
        Some("A") => 0,
        Some("B") => 1,
        Some("C") => 2,
        other => return Err(Status::internal(format!("bad stream type {other:?}"))),
    };

    // Map transactions - handle both transaction hashes (strings) and full transaction objects
    let transactions: Vec<Transaction> = json["transactions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    if v.is_string() {
                        // Transaction hash only - create minimal transaction
                        Some(Transaction {
                            hash: v.as_str().unwrap_or("").to_string(),
                            from: String::new(),
                            to: String::new(),
                            value: String::new(),
                            data: String::new(),
                            nonce: 0,
                            gas_price: String::new(),
                            gas_limit: 0,
                            v: 0,
                            r: String::new(),
                            s: String::new(),
                        })
                    } else {
                        // Full transaction object
                        map_transaction_from_json(v).ok()
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(Block {
        hash,
        parent_hash,
        parent_hashes,
        block_number,
        timestamp,
        difficulty,
        nonce,
        transactions_root,
        transactions,
        stream_type,
    })
}

/// Helper function to map JSON transaction to proto Transaction
#[allow(clippy::result_large_err)]
fn map_transaction_from_json(json: &serde_json::Value) -> Result<Transaction, Status> {
    Ok(Transaction {
        hash: json["hash"].as_str().unwrap_or("").to_string(),
        from: json["from"].as_str().unwrap_or("").to_string(),
        to: json["to"].as_str().unwrap_or("").to_string(),
        value: json["value"].as_str().unwrap_or("0x0").to_string(),
        data: json["input"].as_str().unwrap_or("0x").to_string(),
        nonce: json["nonce"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        gas_price: json["gasPrice"].as_str().unwrap_or("0x0").to_string(),
        gas_limit: json["gas"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        v: json["v"]
            .as_str()
            .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        r: json["r"].as_str().unwrap_or("").to_string(),
        s: json["s"].as_str().unwrap_or("").to_string(),
    })
}

/// Helper function to map JSON log to proto Log
#[allow(clippy::result_large_err)]
fn map_log_from_json(json: &serde_json::Value) -> Result<Log, Status> {
    let topics = json["topics"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(Log {
        address: json["address"].as_str().unwrap_or("").to_string(),
        topics,
        data: json["data"].as_str().unwrap_or("0x").to_string(),
        block_number: json["blockNumber"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        block_hash: json["blockHash"].as_str().unwrap_or("").to_string(),
        transaction_hash: json["transactionHash"].as_str().unwrap_or("").to_string(),
        transaction_index: json["transactionIndex"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        log_index: json["logIndex"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
    })
}

/// Helper function to map JSON receipt to proto TransactionReceipt
#[allow(clippy::result_large_err)]
fn map_receipt_from_json(json: &serde_json::Value) -> Result<TransactionReceipt, Status> {
    let logs = json["logs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| map_log_from_json(v).ok())
                .collect()
        })
        .unwrap_or_default();

    Ok(TransactionReceipt {
        transaction_hash: json["transactionHash"].as_str().unwrap_or("").to_string(),
        block_number: json["blockNumber"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        block_hash: json["blockHash"].as_str().unwrap_or("").to_string(),
        transaction_index: json["transactionIndex"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        from: json["from"].as_str().unwrap_or("").to_string(),
        to: json["to"].as_str().unwrap_or("").to_string(),
        gas_used: json["gasUsed"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        cumulative_gas_used: json["cumulativeGasUsed"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0),
        contract_address: json["contractAddress"].as_str().unwrap_or("").to_string(),
        logs,
        status: json["status"].as_str().unwrap_or("0x0").to_string(),
    })
}

/// Start gRPC server
pub async fn start_grpc_server(
    port: u16,
    rpc_server: Arc<RpcServer>,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = format!("127.0.0.1:{}", port).parse()?;
    let service = BlockchainServiceImpl::new(rpc_server);

    info!("gRPC server listening on http://{}", addr);
    info!("  Supports: HTTP/2, Binary Protobuf, Streaming");

    tonic::transport::Server::builder()
        .add_service(BlockchainServiceServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{Block, BlockHeader, Blockchain};
    use tokio::sync::RwLock;
    use tonic::Code;

    const KEY: &str = "grpc-test-key";
    const ADDRESS: &str = "0x0000000000000000000000000000000000000001";

    /// A chain with one block, behind a JSON-RPC server with or without an API key.
    async fn service(api_key: Option<&str>) -> (BlockchainServiceImpl, String) {
        let blockchain = Arc::new(RwLock::new(Blockchain::new()));
        let header = BlockHeader::new(
            vec![],
            0,
            crate::types::StreamType::StreamA,
            4,
            crate::mining::BASE_FEE_INITIAL,
        );
        let block = Block::new(header, vec![]);
        let hash = format!("0x{}", hex::encode(block.hash));
        blockchain
            .write()
            .await
            .add_block_unchecked(block)
            .await
            .unwrap();
        let rpc = match api_key {
            Some(key) => RpcServer::with_auth(blockchain, key.to_string()),
            None => RpcServer::without_auth(blockchain),
        };
        (BlockchainServiceImpl::new(Arc::new(rpc)), hash)
    }

    /// The optional fields of a call may be left out, and its gas limit is used.
    #[tokio::test]
    async fn a_call_may_leave_out_its_optional_fields() {
        let mut chain = Blockchain::new();
        let executor = crate::evm::EvmTransactionExecutor::new();
        let contract = crate::types::Address([7u8; 20]);
        // GAS, then return it as a 32-byte word.
        executor
            .state()
            .store_contract(contract, hex::decode("5a60005260206000f3").unwrap());
        chain.evm_enabled = true;
        chain.evm_executor = Some(executor);
        let rpc = RpcServer::without_auth(Arc::new(RwLock::new(chain)));
        let service = BlockchainServiceImpl::new(Arc::new(rpc));
        let call = TransactionCall {
            to: format!("0x{}", hex::encode(contract)),
            data: "0x00".to_string(),
            gas_limit: 50_000,
            ..Default::default()
        };
        let request = CallRequest {
            call: Some(call.clone()),
            block_number: String::new(),
        };
        let reply = service.call(Request::new(request)).await.unwrap();
        let left = reply.into_inner().result;
        let left = u128::from_str_radix(left.trim_start_matches("0x"), 16).unwrap();
        assert!(left < 50_000, "{left}");

        let request = EstimateGasRequest { call: Some(call) };
        assert!(service.estimate_gas(Request::new(request)).await.is_ok());
    }

    /// A transaction's reply names its block and its place there, and has no recipient
    /// only if it creates a contract. gRPC gives its data, as JSON-RPC does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transaction_says_where_it_is_and_what_it_carries() {
        let (service, genesis) = service(None).await;
        let account = crate::pqc::PqAccount::new_dilithium3();
        let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
        let sign = |nonce, data: &[u8]| {
            let nobody = [0u8; 20];
            let tx = crate::blockchain::Transaction::with_data(
                account.address(),
                nobody,
                0,
                fee,
                nonce,
                data.to_vec(),
                100_000,
            );
            tx.with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign_pq(&account)
                .unwrap()
        };
        // Init code that stops at once, and a plain transfer to the zero address.
        let (create, burn) = (sign(0, &[0x00]), sign(1, &[]));
        let block = {
            let mut chain = service.rpc_server.blockchain.write().await;
            chain.evm_enabled = true;
            chain.evm_executor = Some(crate::evm::EvmTransactionExecutor::new());
            chain.set_balance(account.address(), 2 * fee).unwrap();
            let genesis = crate::rpc::parse_hash(&genesis).unwrap();
            let mut header = BlockHeader::new(
                vec![genesis],
                1,
                crate::types::StreamType::StreamA,
                4,
                crate::mining::BASE_FEE_INITIAL,
            );
            header.cumulative_work = chain
                .expected_cumulative_work(&header.parent_hashes, header.stream_type, 4)
                .unwrap();
            let block = Block::new(header, vec![create.clone(), burn.clone()]);
            chain.add_block_unchecked(block.clone()).await.unwrap();
            format!("0x{}", hex::encode(block.hash))
        };

        let zero = format!("0x{}", "00".repeat(20));
        let cases = [
            (&create, "0x0", "0x00", serde_json::Value::Null),
            (&burn, "0x1", "0x", serde_json::json!(zero)),
        ];
        for (tx, index, data, to) in cases {
            let hash = format!("0x{}", hex::encode(tx.hash));
            for method in ["eth_getTransactionByHash", "eth_getTransactionReceipt"] {
                let request = crate::rpc::JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    method: method.to_string(),
                    params: Some(serde_json::json!([hash])),
                    id: Some(serde_json::json!(1)),
                };
                let reply = service.rpc_server.handle_request(request, None, None).await;
                let reply = reply.result.expect(method);
                assert_eq!(reply["blockHash"], block.as_str(), "{method}");
                assert_eq!(reply["transactionIndex"], index, "{method}");
                assert_eq!(reply["blockNumber"], "0x1", "{method}");
                assert_eq!(reply["to"], to, "{method}");
            }

            let request = GetTransactionByHashRequest { hash };
            let reply = service.get_transaction_by_hash(Request::new(request)).await;
            let found = reply.unwrap().into_inner().transaction.unwrap();
            assert_eq!(found.data, data);
            assert_eq!(found.to, to.as_str().unwrap_or_default());
        }

        // Two transactions in two blocks. JSON-RPC gives the average as a decimal number.
        let stats = service.get_dag_stats(Request::new(GetDagStatsRequest {}));
        assert_eq!(stats.await.unwrap().into_inner().avg_txs_per_block, 1);
    }

    /// JSON-RPC names the stream by letter, gRPC by number.
    #[test]
    fn a_block_keeps_its_stream() {
        use crate::types::StreamType::{StreamA, StreamB, StreamC};
        for (number, stream) in [(0, StreamA), (1, StreamB), (2, StreamC)] {
            let header = BlockHeader::new(vec![], 0, stream, 4, crate::mining::BASE_FEE_INITIAL);
            let json = crate::rpc::block_to_json(&Block::new(header, vec![]), 0, &[]);
            assert_eq!(map_block_from_json(&json).unwrap().stream_type, number);
        }
    }

    fn with_key<T>(message: T, header: &str, key: &str) -> Request<T> {
        let mut request = Request::new(message);
        request.metadata_mut().insert(
            header.parse::<tonic::metadata::MetadataKey<_>>().unwrap(),
            key.parse().unwrap(),
        );
        request
    }

    fn balance(address: &str) -> GetBalanceRequest {
        GetBalanceRequest {
            address: address.to_string(),
            block_number: String::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reads_answer_from_the_chain() {
        let (service, _) = service(None).await;

        let number = service
            .get_block_number(Request::new(GetBlockNumberRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(number.block_number, "0x0");

        let balance = service
            .get_balance(Request::new(balance(ADDRESS)))
            .await
            .unwrap();
        assert_eq!(balance.into_inner().balance, "0x0");

        let count = service
            .get_transaction_count(Request::new(GetTransactionCountRequest {
                address: ADDRESS.to_string(),
                block_number: "latest".to_string(),
            }))
            .await
            .unwrap();
        assert_eq!(count.into_inner().count, "0x0");

        let stats = service
            .get_dag_stats(Request::new(GetDagStatsRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(stats.total_blocks >= 1, "{stats:?}");

        let peers = service
            .get_peer_count(Request::new(GetPeerCountRequest {}))
            .await
            .unwrap();
        assert_eq!(peers.into_inner().peer_count, 0);

        let gas = service
            .get_gas_price(Request::new(GetGasPriceRequest {}))
            .await
            .unwrap();
        assert!(gas.into_inner().gas_price.starts_with("0x"));

        let code = service
            .get_code(Request::new(GetCodeRequest {
                address: ADDRESS.to_string(),
                block_number: String::new(),
            }))
            .await
            .unwrap();
        assert_eq!(code.into_inner().code, "0x");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_blocks_by_number_and_hash() {
        let (service, hash) = service(None).await;

        let by_number = service
            .get_block_by_number(Request::new(GetBlockByNumberRequest {
                block_number: "0x0".to_string(),
                include_transactions: true,
            }))
            .await
            .unwrap()
            .into_inner()
            .block
            .expect("block 0");
        assert_eq!(by_number.hash, hash);
        assert_eq!(by_number.block_number, 0);

        let by_hash = service
            .get_block_by_hash(Request::new(GetBlockByHashRequest {
                hash: hash.clone(),
                include_transactions: false,
            }))
            .await
            .unwrap()
            .into_inner()
            .block
            .expect("block by hash");
        assert_eq!(by_hash.hash, hash);

        // Missing is an empty answer, not an error.
        let missing = service
            .get_block_by_number(Request::new(GetBlockByNumberRequest {
                block_number: "0x99".to_string(),
                include_transactions: false,
            }))
            .await
            .unwrap();
        assert!(missing.into_inner().block.is_none());
        let missing = service
            .get_block_by_hash(Request::new(GetBlockByHashRequest {
                hash: format!("0x{}", "ab".repeat(32)),
                include_transactions: false,
            }))
            .await
            .unwrap();
        assert!(missing.into_inner().block.is_none());
        let missing = service
            .get_transaction_receipt(Request::new(GetTransactionReceiptRequest {
                hash: format!("0x{}", "cd".repeat(32)),
            }))
            .await
            .unwrap();
        assert!(missing.into_inner().receipt.is_none());
    }

    /// The gRPC server applies the JSON-RPC key check. A refused call used to come
    /// back as a successful "0x0" or "0x".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_the_api_key_is_required_and_read_from_metadata() {
        let (service, _) = service(Some(KEY)).await;

        let refused = service
            .get_gas_price(Request::new(GetGasPriceRequest {}))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
        let refused = service
            .get_code(with_key(
                GetCodeRequest {
                    address: ADDRESS.to_string(),
                    block_number: String::new(),
                },
                "x-api-key",
                "wrong",
            ))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");

        for header in ["x-api-key", "api-key"] {
            let gas = service
                .get_gas_price(with_key(GetGasPriceRequest {}, header, KEY))
                .await;
            assert!(gas.is_ok(), "{header}: {gas:?}");
        }

        // Public reads need no key, as over JSON-RPC.
        assert!(service
            .get_balance(Request::new(balance(ADDRESS)))
            .await
            .is_ok());
    }

    /// Bad input is InvalidArgument, never a made-up zero.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_bad_input_is_an_invalid_argument() {
        let (service, _) = service(None).await;

        for address in ["0xzz", "", "0x1234", "not an address"] {
            let refused = service
                .get_balance(Request::new(balance(address)))
                .await
                .unwrap_err();
            assert_eq!(
                refused.code(),
                Code::InvalidArgument,
                "{address:?}: {refused:?}"
            );
        }

        let refused = service
            .get_transaction_by_hash(Request::new(GetTransactionByHashRequest {
                hash: "0xnothex".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");

        let refused = service
            .send_raw_transaction(Request::new(SendRawTransactionRequest {
                raw_transaction: "0x00".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");

        let refused = service
            .call(Request::new(CallRequest {
                call: None,
                block_number: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
        let refused = service
            .estimate_gas(Request::new(EstimateGasRequest { call: None }))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    }

    #[test]
    fn test_json_rpc_errors_map_to_grpc_codes() {
        use crate::rpc::JsonRpcError;
        let status = |code: i32, message: &str| {
            rpc_status(&JsonRpcError {
                code,
                message: message.to_string(),
                data: None,
            })
            .code()
        };
        assert_eq!(
            status(-32001, "Unauthorized: Invalid or missing API key"),
            Code::Unauthenticated
        );
        assert_eq!(status(-32007, "Block not found"), Code::NotFound);
        assert_eq!(status(-32002, "Transaction not found"), Code::NotFound);
        assert_eq!(status(-32602, "Invalid params"), Code::InvalidArgument);
        assert_eq!(status(-32003, "Invalid address"), Code::InvalidArgument);
        assert_eq!(status(-32004, "Invalid transaction"), Code::InvalidArgument);
        assert_eq!(status(-32600, "Invalid request"), Code::InvalidArgument);
        assert_eq!(status(-32601, "Method not found"), Code::Unimplemented);
        assert_eq!(
            status(-32005, "Rate limit exceeded"),
            Code::ResourceExhausted
        );
        assert_eq!(status(-32006, "Busy"), Code::Unavailable);
        assert_eq!(status(-32603, "Internal error"), Code::Internal);
        assert_eq!(status(-32000, "Execution reverted"), Code::Internal);
    }
}
