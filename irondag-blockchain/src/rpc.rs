//! JSON-RPC 2.0 API Server
//!
//! Provides Ethereum-compatible JSON-RPC methods for external tool integration
//!
//! Copyright (c) 2024-2025 IronDAG Contributors
//! Licensed under the BUSL-1.1 License (see LICENSE file)
//!
//! This file holds the request and response types, `RpcServer` with its limits and
//! API key check, the request router, and the helpers that read parameters and write
//! replies. The methods themselves are in the modules below: `eth` for `eth_*` and
//! `net_*`, `chain`, `ordering` and `admin` for `irondag_*`, `grpc` and `v2` for gRPC.

mod admin;
mod chain;
mod eth;
pub mod grpc;
mod ordering;
pub mod rate_limit;
pub mod v2; // Binary-optimized gRPC v2 (3.3x faster)

use crate::blockchain::{Block, Blockchain, Transaction};
use crate::types::{Address, Hash, DEFAULT_CHAIN_ID};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// Longest a call waits for the blockchain read lock before it answers "Node busy".
const RPC_LOCK_TIMEOUT_MS: u64 = 30_000;

/// Maximum number of entries in the response cache (evict one when full)
const RESPONSE_CACHE_MAX_SIZE: usize = 1000;

/// RPC request timeout constants for production hardening
/// Default timeout for write operations (30 seconds)
const RPC_DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Timeout for read-only operations (15 seconds)
const RPC_READ_TIMEOUT_SECS: u64 = 15;
/// Maximum response size (10MB) to prevent resource exhaustion
const RPC_MAX_RESPONSE_SIZE: usize = 10 * 1024 * 1024;
/// Maximum batch request size (100 requests)
const RPC_MAX_BATCH_SIZE: usize = 100;
/// Calls of one batch that run at once. The rest wait, so one request cannot put
/// a hundred heavy calls on the chain lock together.
const RPC_BATCH_CONCURRENCY: usize = 4;
/// Most blocks one `irondag_getBlocksByStream` call returns. It is public, and a
/// block older than `SLIM_DEPTH` is read back from the store.
const MAX_STREAM_BLOCKS: usize = 25;
/// Most recent blocks `irondag_getTimeLockedTransactions` looks through, and the
/// most transactions it returns.
const TIME_LOCK_SCAN_BLOCKS: usize = 10_000;
const MAX_TIME_LOCKED_RESULTS: usize = 1_000;
/// Most transactions one `irondag_getAddressTransactions` call returns.
const MAX_ADDRESS_TRANSACTIONS: usize = 500;

/// Most block numbers one `eth_getLogs` call searches.
const MAX_LOG_BLOCKS: u64 = 10_000;
/// Most addresses, and most topics in each position, an `eth_getLogs` filter names.
const MAX_LOG_FILTER_VALUES: usize = 1_000;

/// Reply for the removed key-handling methods. The node never holds account secrets.
const CLIENT_SIDE_KEYS_MESSAGE: &str = "Keys are generated and transactions signed client-side (IronDAG desktop wallet); submit signed transactions with irondag_sendRawTransaction";

/// Hex address length constant (0x + 40 hex chars = 42 chars)
/// Used for Ethereum address validation: 2 (0x prefix) + 20 bytes * 2 (hex) = 42
const HEX_ADDRESS_LEN: usize = 42;

/// Hash length constant (0x + 64 hex chars = 66 chars)
/// Used for Ethereum hash validation: 2 (0x prefix) + 32 bytes * 2 (hex) = 66
const HEX_HASH_LEN: usize = 66;

/// The gas price `eth_gasPrice` and gRPC v2 suggest: the latest block's base fee
/// plus a 0.1 gwei tip, for wallets that send legacy transactions.
pub(crate) fn suggested_gas_price(blockchain: &Blockchain) -> u128 {
    let base_fee = blockchain
        .get_latest_block()
        .map(|b| b.header.base_fee_per_gas)
        .unwrap_or(crate::mining::BASE_FEE_INITIAL);
    base_fee + 100_000_000u128
}

/// Slow request threshold for logging (5 seconds)
const RPC_SLOW_REQUEST_THRESHOLD_SECS: u64 = 5;
/// Info-level logging threshold (1 second)
const RPC_INFO_LOG_THRESHOLD_SECS: u64 = 1;

/// Most blocks one `irondag_getMevMetrics` call analyses.
const MAX_MEV_BLOCKS: u64 = 100;

/// Check if a method is a read-only operation (for timeout selection)
/// Reads get `RPC_READ_TIMEOUT_SECS`, writes `RPC_DEFAULT_TIMEOUT_SECS`.
#[inline]
fn is_read_method(method: &str) -> bool {
    !is_state_changing_method(method)
}

/// Check if a method modifies state. These get the write timeout
/// (`RPC_DEFAULT_TIMEOUT_SECS`) instead of the read one.
#[inline]
fn is_state_changing_method(method: &str) -> bool {
    matches!(
        method,
        "eth_sendRawTransaction"
            | "irondag_sendRawTransaction"
            | "eth_sendTransaction"
            | "irondag_faucet"
    )
}

/// Check if a method is public (doesn't require authentication).
/// Only reads served from an index or the account map belong here (no chain scans), so a
/// block explorer can use them without a key; the per-IP rate limit still applies.
#[inline]
fn is_public_method(method: &str) -> bool {
    matches!(
        method,
        "eth_blockNumber"
            | "net_version"
            | "net_peerCount"
            | "eth_chainId"
            | "eth_syncing"
            | "eth_getBlockByNumber"
            | "eth_getBlockByHash"
            | "eth_getTransactionByHash"
            | "eth_getTransactionReceipt"
            | "eth_getBalance"
            | "eth_getTransactionCount"
            | "irondag_getDagStats"
            | "irondag_getTps"
            | "irondag_getBlocksByStream"
            | "irondag_getStreamCounts"
            | "irondag_getNetworkHealth"
            | "irondag_getAddressTransactions"
    )
}

/// Generate a random 32-byte API key as a hex string.
/// Uses rand::thread_rng() for cryptographically secure random bytes.
fn generate_random_api_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

// ============================================================================
// JSON-RPC 2.0 Standard Error Codes
// ============================================================================

/// Parse error - Invalid JSON was received
pub const RPC_PARSE_ERROR: i32 = -32700;
/// Invalid request - JSON is not a valid Request object
pub const RPC_INVALID_REQUEST: i32 = -32600;
/// Method not found - Method does not exist
pub const RPC_METHOD_NOT_FOUND: i32 = -32601;
/// Invalid params - Invalid method parameters
pub const RPC_INVALID_PARAMS: i32 = -32602;
/// Internal error - Internal JSON-RPC error
pub const RPC_INTERNAL_ERROR: i32 = -32603;

/// A contract reverted. The code Ethereum nodes use, with the revert data in `data`.
pub const RPC_EXECUTION_REVERTED: i32 = 3;

// Application-specific error codes (-32000 to -32099). Each code has one meaning.
/// Missing or wrong API key. Nodes have always sent -32001 for this, and clients
/// check for it, so it keeps the code.
pub const RPC_UNAUTHORIZED: i32 = -32001;
/// Block not found, from `eth_getLogs`. It shared -32001 with unauthorized, so it
/// moved. Other methods answer a missing block with a `null` result.
pub const RPC_BLOCK_NOT_FOUND: i32 = -32007;
/// Transaction not found
pub const RPC_TX_NOT_FOUND: i32 = -32002;
/// Invalid address format
pub const RPC_INVALID_ADDRESS: i32 = -32003;
/// Invalid transaction
pub const RPC_INVALID_TX: i32 = -32004;
/// Rate limit exceeded
pub const RPC_RATE_LIMITED: i32 = -32005;
/// Resource unavailable (lock timeout, etc.)
pub const RPC_RESOURCE_UNAVAILABLE: i32 = -32006;

// ============================================================================
// Error Constructor Helpers (STYLE-02)
// ============================================================================
// These helpers reduce repetitive inline JsonRpcError construction.
// ============================================================================

/// Create a standard JSON-RPC error with a code and message.
#[inline]
fn rpc_error(code: i32, message: &str) -> JsonRpcError {
    JsonRpcError {
        code,
        message: message.to_string(),
        data: None,
    }
}

/// Create an error for missing parameters.
#[inline]
fn missing_params_error() -> JsonRpcError {
    rpc_error(RPC_INVALID_PARAMS, "Invalid params")
}

/// Create an error for an invalid parameter value.
#[inline]
fn invalid_param_error(param_name: &str) -> JsonRpcError {
    JsonRpcError {
        code: RPC_INVALID_PARAMS,
        message: format!("Invalid {} parameter", param_name),
        data: None,
    }
}

// ============================================================================
// Parameter Extraction Helpers (STYLE-03)
// ============================================================================
// These helpers reduce repetitive params.as_array().and_then(|arr| arr.get(N))
// patterns throughout the method handlers.
// ============================================================================

/// Extract a string parameter at the given index from a JSON array.
/// Returns None if params is not an array, index out of bounds, or not a string.
#[inline]
fn extract_str_param(params: &[Value], index: usize) -> Option<&str> {
    params.get(index).and_then(|v| v.as_str())
}

/// Extract an address parameter at the given index from a JSON array.
/// Returns an error if the address is invalid.
#[inline]
fn extract_address_param(params: &[Value], index: usize) -> Result<Address, JsonRpcError> {
    let addr_str =
        extract_str_param(params, index).ok_or_else(|| invalid_param_error("address"))?;
    parse_address(addr_str)
}

/// Extract a hash parameter at the given index from a JSON array.
/// Returns an error if the hash is invalid.
#[inline]
fn extract_hash_param(params: &[Value], index: usize) -> Result<Hash, JsonRpcError> {
    let hash_str = extract_str_param(params, index).ok_or_else(|| invalid_param_error("hash"))?;
    parse_hash(hash_str)
}

/// The parameter at an index, or `None` if it is missing or null. Params that aren't an
/// array are refused, so a method never runs without what the caller gave.
fn optional_param(params: &Option<Value>, index: usize) -> Result<Option<&Value>, JsonRpcError> {
    match params {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(params)) => Ok(params.get(index).filter(|v| !v.is_null())),
        Some(_) => Err(rpc_error(RPC_INVALID_PARAMS, "Params must be an array")),
    }
}

/// An optional whole number: a JSON number or 0x hex.
fn optional_number(
    params: &Option<Value>,
    index: usize,
    name: &str,
) -> Result<Option<u64>, JsonRpcError> {
    let Some(value) = optional_param(params, index)? else {
        return Ok(None);
    };
    let hex = value.as_str().filter(|s| s.starts_with("0x"));
    value
        .as_u64()
        .or_else(|| parse_hex_number(hex?).ok())
        .map(Some)
        .ok_or_else(|| {
            let message = format!("Invalid '{name}': expected a whole number or 0x hex");
            rpc_error(RPC_INVALID_PARAMS, &message)
        })
}

// ============================================================================
// Validation Helpers (centralized, no external dependencies)
// ============================================================================

/// Validate hex string format (must start with 0x, valid hex chars)
#[inline]
pub fn validate_hex(value: &str) -> Result<(), JsonRpcError> {
    if !value.starts_with("0x") {
        return Err(JsonRpcError {
            code: RPC_INVALID_PARAMS,
            message: "Hex string must start with 0x".to_string(),
            data: Some(json!({"value": value})),
        });
    }

    let hex_part = &value[2..];
    if !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(JsonRpcError {
            code: RPC_INVALID_PARAMS,
            message: "Invalid hex characters".to_string(),
            data: Some(json!({"value": value})),
        });
    }

    Ok(())
}

/// Validate Ethereum address format (0x + 40 hex chars = 20 bytes)
#[inline]
pub fn validate_address(address: &str) -> Result<(), JsonRpcError> {
    validate_hex(address)?;

    if address.len() != HEX_ADDRESS_LEN {
        return Err(JsonRpcError {
            code: RPC_INVALID_ADDRESS,
            message: format!(
                "Address must be 20 bytes ({} chars with 0x), got {}",
                HEX_ADDRESS_LEN,
                address.len()
            ),
            data: Some(json!({"address": address})),
        });
    }

    Ok(())
}

/// Validate block number parameter (hex number or tag)
#[inline]
pub fn validate_block_param(value: &str) -> Result<(), JsonRpcError> {
    // Tags are valid
    if matches!(
        value,
        "latest" | "earliest" | "pending" | "safe" | "finalized"
    ) {
        return Ok(());
    }

    validate_hex(value)?;

    // Sanity check for reasonable block number
    let num = u64::from_str_radix(&value[2..], 16).map_err(|_| JsonRpcError {
        code: RPC_INVALID_PARAMS,
        message: "Invalid block number".to_string(),
        data: Some(json!({"value": value})),
    })?;

    if num > 10_000_000_000 {
        return Err(JsonRpcError {
            code: RPC_INVALID_PARAMS,
            message: "Block number unreasonably high".to_string(),
            data: Some(json!({"value": value, "max": 10_000_000_000u64})),
        });
    }

    Ok(())
}

/// Validate hash format (0x + 64 hex chars = 32 bytes)
#[inline]
pub fn validate_hash(hash: &str) -> Result<(), JsonRpcError> {
    validate_hex(hash)?;

    if hash.len() != HEX_HASH_LEN {
        return Err(JsonRpcError {
            code: RPC_INVALID_PARAMS,
            message: format!(
                "Hash must be 32 bytes ({} chars with 0x), got {}",
                HEX_HASH_LEN,
                hash.len()
            ),
            data: Some(json!({"hash": hash})),
        });
    }

    Ok(())
}

/// Parse hex string to bytes (after validation)
#[inline]
pub fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>, JsonRpcError> {
    hex::decode(&hex[2..]).map_err(|e| JsonRpcError {
        code: RPC_INVALID_PARAMS,
        message: format!("Failed to decode hex: {}", e),
        data: None,
    })
}

/// Parse address string to Address
#[inline]
pub fn parse_address(address: &str) -> Result<Address, JsonRpcError> {
    validate_address(address)?;
    let bytes = parse_hex_bytes(address)?;
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&bytes);
    Ok(Address(addr))
}

/// Parse hash string to Hash
#[inline]
pub fn parse_hash(hash: &str) -> Result<Hash, JsonRpcError> {
    validate_hash(hash)?;
    let bytes = parse_hex_bytes(hash)?;
    let mut h = [0u8; 32];
    h.copy_from_slice(&bytes);
    Ok(Hash(h))
}

// ============================================================================
// JSON-RPC Types
// ============================================================================

/// JSON-RPC 2.0 Request
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    pub params: Option<Value>,
    pub id: Option<Value>,
}

/// JSON-RPC 2.0 Response
#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
    pub id: Option<Value>,
}

/// JSON-RPC Error
#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// RPC server
/// Why a batch reply was not sent.
#[derive(Debug, PartialEq)]
enum BatchTooLarge {
    /// The reply passed the limit; the bytes written when it did.
    Size(usize),
    Serialize(String),
}

/// Serialize a batch reply (a JSON array, as `serde_json::to_vec` writes it) as its
/// responses arrive, and stop at the first one that takes it past `max` bytes: the
/// calls not yet run are dropped, not run and then thrown away.
async fn serialize_batch(
    responses: impl futures::Stream<Item = JsonRpcResponse>,
    max: usize,
) -> Result<Vec<u8>, BatchTooLarge> {
    use futures::StreamExt;
    let mut responses = std::pin::pin!(responses);
    let mut bytes = vec![b'['];
    while let Some(response) = responses.next().await {
        if bytes.len() > 1 {
            bytes.push(b',');
        }
        serde_json::to_writer(&mut bytes, &response)
            .map_err(|e| BatchTooLarge::Serialize(e.to_string()))?;
        if bytes.len() + 1 > max {
            return Err(BatchTooLarge::Size(bytes.len() + 1));
        }
    }
    bytes.push(b']');
    Ok(bytes)
}

pub struct RpcServer {
    blockchain: Arc<RwLock<Blockchain>>,
    network_manager: Option<Arc<crate::network::NetworkManager>>,
    rate_limiter: Option<Arc<rate_limit::RateLimiter>>,
    /// Per-IP rate limiter (when set and client IP available, used instead of or in addition to global)
    per_ip_rate_limiter: Option<Arc<rate_limit::PerIpRateLimiter>>,
    /// Reverse proxy whose `X-Real-IP` header names the client
    trusted_proxy: Option<std::net::IpAddr>,
    /// Per-IP rate limiter specifically for transaction submission (100 tx/min per IP)
    tx_submission_rate_limiter: Option<Arc<rate_limit::PerIpRateLimiter>>,
    metrics: Option<crate::metrics::MetricsHandle>,
    /// Mining manager for fairness metrics
    mining_manager: Option<Arc<crate::mining::MiningManager>>,
    /// API key hash for authentication (only hash is stored; key never kept in memory). If None, auth disabled.
    api_key_hash: Option<blake3::Hash>,
    /// Chain ID for EIP-155 and network identification
    chain_id: u64,
    /// The only folder the snapshot methods read or write.
    snapshot_dir: std::path::PathBuf,
    /// This node's miner address (reported as coinbase in eth_getBlock*).
    miner_address: Address,
    /// Response cache for read-only methods (TTL + block-based invalidation)
    response_cache:
        Arc<tokio::sync::RwLock<std::collections::HashMap<String, (Value, Instant, u64)>>>,
    /// Direct access to blockchain's cached block number (lock-free)
    blockchain_cached_block_number: Arc<AtomicU64>,
    /// Direct access to the accounts DashMap for lock-free balance/nonce queries.
    /// Shared Arc — always reflects the latest committed state.
    accounts_cache: Arc<dashmap::DashMap<Address, crate::blockchain::AccountState>>,
    /// The chain's database, asked after each call whether it failed.
    database: Option<Arc<crate::storage::Database>>,
    /// RPC request counter for metrics (total requests processed)
    rpc_requests_total: Arc<AtomicU64>,
    /// RPC error counter for metrics (total errors)
    rpc_errors_total: Arc<AtomicU64>,
    /// Trace ID counter for request observability (atomic u64 for unique IDs)
    trace_id_counter: Arc<AtomicU64>,
}

impl RpcServer {
    /// Create RPC server with auto-generated API key (secure-by-default).
    /// Prints the generated key to stdout for the operator.
    pub fn new(blockchain: Arc<RwLock<Blockchain>>) -> Self {
        Self::new_with_chain_id(blockchain, DEFAULT_CHAIN_ID)
    }

    /// Create RPC server with auto-generated API key and specified chain ID.
    /// Prints the generated key to stdout for the operator.
    pub fn new_with_chain_id(blockchain: Arc<RwLock<Blockchain>>, chain_id: u64) -> Self {
        let mut server = Self::with_chain_id(blockchain, chain_id);
        let api_key = generate_random_api_key();
        println!("================================================================");
        println!("  RPC API KEY: {}", api_key);
        println!("  This key changes on every restart unless you set a static key");
        println!("  via --rpc-api-key <KEY> or the IRONDAG_API_KEY env var.");
        println!("================================================================");
        info!("RPC API Key generated (use full key shown at startup)");
        server.api_key_hash = Some(blake3::hash(api_key.as_bytes()));
        server
    }

    /// Create RPC server WITHOUT authentication (for local development only).
    /// WARNING: This disables all API key checks. Do not use in production.
    pub fn without_auth(blockchain: Arc<RwLock<Blockchain>>) -> Self {
        Self::with_chain_id(blockchain, DEFAULT_CHAIN_ID)
    }

    /// Create RPC server WITHOUT authentication and specified chain ID (for local development only).
    /// WARNING: This disables all API key checks. Do not use in production.
    pub fn without_auth_with_chain_id(blockchain: Arc<RwLock<Blockchain>>, chain_id: u64) -> Self {
        Self::with_chain_id(blockchain, chain_id)
    }

    pub fn with_chain_id(blockchain: Arc<RwLock<Blockchain>>, chain_id: u64) -> Self {
        // Get direct reference to blockchain's cached block number (one-time lock acquisition)
        let (blockchain_cached_block_number, accounts_cache, database) = {
            let bc = match blockchain.try_read() {
                Ok(guard) => guard,
                Err(e) => {
                    tracing::error!(
                        "Failed to acquire blockchain lock during RPC server initialization: {}",
                        e
                    );
                    panic!(
                        "Failed to acquire blockchain lock during RPC server initialization: {}",
                        e
                    );
                }
            };
            (
                bc.get_cached_block_number_arc(),
                bc.accounts_arc(),
                bc.database(),
            )
        };

        Self {
            blockchain,
            network_manager: None,
            rate_limiter: None,
            per_ip_rate_limiter: None,
            trusted_proxy: None,
            tx_submission_rate_limiter: None,
            metrics: None,
            mining_manager: None,
            api_key_hash: None,
            chain_id,
            snapshot_dir: std::path::PathBuf::from(SNAPSHOT_DIR),
            miner_address: Address::zero(),
            response_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            blockchain_cached_block_number,
            accounts_cache,
            database,
            rpc_requests_total: Arc::new(AtomicU64::new(0)),
            rpc_errors_total: Arc::new(AtomicU64::new(0)),
            trace_id_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Create RPC server with API key authentication. Key is hashed immediately; plain key is not stored.
    pub fn with_auth(blockchain: Arc<RwLock<Blockchain>>, api_key: String) -> Self {
        Self::with_chain_id_and_auth(blockchain, DEFAULT_CHAIN_ID, api_key)
    }

    /// Create RPC server with chain ID and API key authentication. Key is hashed immediately; plain key is not stored.
    pub fn with_chain_id_and_auth(
        blockchain: Arc<RwLock<Blockchain>>,
        chain_id: u64,
        api_key: String,
    ) -> Self {
        let mut server = Self::with_chain_id(blockchain, chain_id);
        server.api_key_hash = Some(blake3::hash(api_key.as_bytes()));
        server
    }

    /// Create RPC server with rate limiting
    pub fn with_rate_limit(
        blockchain: Arc<RwLock<Blockchain>>,
        max_tokens: u32,
        tokens_per_second: f64,
    ) -> Self {
        Self::with_chain_id_and_rate_limit(
            blockchain,
            DEFAULT_CHAIN_ID,
            max_tokens,
            tokens_per_second,
        )
    }

    /// Create RPC server with chain ID and rate limiting
    pub fn with_chain_id_and_rate_limit(
        blockchain: Arc<RwLock<Blockchain>>,
        chain_id: u64,
        max_tokens: u32,
        tokens_per_second: f64,
    ) -> Self {
        // Get direct reference to blockchain's cached block number BEFORE moving blockchain
        let (blockchain_cached_block_number, accounts_cache, database) = {
            let bc = match blockchain.try_read() {
                Ok(guard) => guard,
                Err(e) => {
                    tracing::error!(
                        "Failed to acquire blockchain lock during RPC server initialization: {}",
                        e
                    );
                    panic!(
                        "Failed to acquire blockchain lock during RPC server initialization: {}",
                        e
                    );
                }
            };
            (
                bc.get_cached_block_number_arc(),
                bc.accounts_arc(),
                bc.database(),
            )
        };

        Self {
            blockchain,
            network_manager: None,
            rate_limiter: Some(Arc::new(rate_limit::RateLimiter::new(
                max_tokens,
                tokens_per_second,
            ))),
            per_ip_rate_limiter: None,
            trusted_proxy: None,
            tx_submission_rate_limiter: None,
            metrics: None,
            mining_manager: None,
            api_key_hash: None,
            chain_id,
            snapshot_dir: std::path::PathBuf::from(SNAPSHOT_DIR),
            miner_address: Address::zero(),
            response_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            blockchain_cached_block_number,
            accounts_cache,
            database,
            rpc_requests_total: Arc::new(AtomicU64::new(0)),
            rpc_errors_total: Arc::new(AtomicU64::new(0)),
            trace_id_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Create RPC server with rate limiting and authentication
    pub fn with_rate_limit_and_auth(
        blockchain: Arc<RwLock<Blockchain>>,
        max_tokens: u32,
        tokens_per_second: f64,
        api_key: String,
    ) -> Self {
        let mut server = Self::with_rate_limit(blockchain, max_tokens, tokens_per_second);
        server.api_key_hash = Some(blake3::hash(api_key.as_bytes()));
        server
    }

    /// Set API key by hashing it; plain key is not stored.
    pub fn set_api_key(&mut self, api_key: String) {
        self.api_key_hash = Some(blake3::hash(api_key.as_bytes()));
    }

    pub fn set_miner_address(&mut self, address: Address) {
        self.miner_address = address;
    }

    /// Keep snapshots in the node's data directory.
    pub fn set_data_dir(&mut self, data_dir: &str) {
        self.snapshot_dir = std::path::Path::new(data_dir).join(SNAPSHOT_DIR);
    }

    /// Take the client's address from `X-Real-IP` on connections from this proxy.
    pub fn set_trusted_proxy(&mut self, proxy: Option<std::net::IpAddr>) {
        self.trusted_proxy = proxy;
    }

    /// The proxy `set_trusted_proxy` named.
    pub fn trusted_proxy(&self) -> Option<std::net::IpAddr> {
        self.trusted_proxy
    }

    /// The address a request counts against: the one the trusted proxy names, or
    /// else the connection's own.
    pub fn client_ip(
        &self,
        connection: std::net::IpAddr,
        x_real_ip: Option<&str>,
    ) -> std::net::IpAddr {
        if self.trusted_proxy != Some(connection) {
            return connection;
        }
        x_real_ip
            .and_then(|ip| ip.parse().ok())
            .unwrap_or(connection)
    }

    /// Set per-IP rate limiter (when set and client IP available, used for rate check)
    pub fn set_per_ip_rate_limiter(&mut self, limiter: Arc<rate_limit::PerIpRateLimiter>) {
        self.per_ip_rate_limiter = Some(limiter);
    }

    /// Set per-IP rate limiter for transaction submission (100 tx/min per IP by default)
    /// This provides DoS protection specifically for eth_sendRawTransaction and irondag_sendRawTransaction
    pub fn set_tx_submission_rate_limiter(&mut self, limiter: Arc<rate_limit::PerIpRateLimiter>) {
        self.tx_submission_rate_limiter = Some(limiter);
    }

    /// Wait for the chain's read lock, at most `RPC_LOCK_TIMEOUT_MS`.
    ///
    /// tokio's lock is a first-in, first-out queue: a call waits for the writers ahead
    /// of it and goes before any that ask later, however often blocks are added.
    ///
    /// Drop the guard before asking for another. With a writer queued between the two,
    /// the second would wait for the writer and the writer for the first.
    async fn acquire_blockchain_read(
        &self,
    ) -> Result<tokio::sync::RwLockReadGuard<'_, Blockchain>, JsonRpcError> {
        tokio::time::timeout(
            Duration::from_millis(RPC_LOCK_TIMEOUT_MS),
            self.blockchain.read(),
        )
        .await
        .map_err(|_| JsonRpcError {
            code: -32000,
            message: "Node busy (mining in progress), please retry".to_string(),
            data: None,
        })
    }

    /// Check if authentication is required for a method
    fn requires_auth(&self, method: &str) -> bool {
        // If no API key is set, authentication is disabled
        if self.api_key_hash.is_none() {
            return false;
        }

        // Public methods don't require authentication
        !is_public_method(method)
    }

    /// Verify API key from request. Only accepts key via X-API-Key header (not in params).
    /// Compares hash(provided_key) to stored hash using constant-time comparison.
    fn verify_api_key(&self, _request: &JsonRpcRequest, api_key_header: Option<&str>) -> bool {
        self.api_key_matches(api_key_header)
    }

    /// Whether `key` is this server's API key, or the server has none.
    pub(crate) fn api_key_matches(&self, api_key_header: Option<&str>) -> bool {
        let stored_hash = match &self.api_key_hash {
            Some(h) => h,
            None => return true,
        };
        let Some(header_key) = api_key_header else {
            return false;
        };
        // blake3::Hash compares in constant time.
        blake3::hash(header_key.as_bytes()) == *stored_hash
    }

    /// Whether an HTTP request from `client_ip` came with this server's API key, for
    /// the replies that depend on it before any RPC call is answered. A wrong key
    /// uses up the address's rate limit. Once that is used up the answer is None,
    /// for the right key too, so the reply can't tell a guesser which one is right.
    pub(crate) async fn check_key(
        &self,
        api_key_header: Option<&str>,
        client_ip: std::net::IpAddr,
    ) -> Option<bool> {
        let matches = self.api_key_matches(api_key_header);
        let Some(limiter) = &self.per_ip_rate_limiter else {
            return Some(matches);
        };
        if self.api_key_hash.is_none() || api_key_header.is_none() {
            return Some(matches);
        }
        if !limiter.has_token(client_ip) || (!matches && !limiter.try_acquire(client_ip).await) {
            return None;
        }
        Some(matches)
    }

    /// Take one request from the rate limit: per IP when available, else global.
    async fn check_rate_limit(
        &self,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<(), JsonRpcError> {
        let allowed = if let (Some(limiter), Some(ip)) = (&self.per_ip_rate_limiter, client_ip) {
            limiter.try_acquire(ip).await
        } else if let Some(limiter) = &self.rate_limiter {
            limiter.try_acquire().await
        } else {
            true
        };
        if allowed {
            return Ok(());
        }
        Err(JsonRpcError {
            code: -32005,
            message: "Rate limit exceeded".to_string(),
            data: None,
        })
    }

    /// The error for an HTTP request refused before any of its calls is answered.
    /// It counts as one request, in the metrics and in the rate limit.
    async fn refuse(
        &self,
        error: JsonRpcError,
        client_ip: Option<std::net::IpAddr>,
    ) -> JsonRpcError {
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);
        self.rpc_errors_total.fetch_add(1, Ordering::Relaxed);
        if let Err(over_limit) = self.check_rate_limit(client_ip).await {
            return over_limit;
        }
        warn!("RPC request refused: {}", error.message);
        error
    }

    /// The reply to an HTTP body: one call, or a batch of them in an array.
    pub async fn handle_body(
        &self,
        body: &[u8],
        api_key_header: Option<&str>,
        client_ip: std::net::IpAddr,
    ) -> Vec<u8> {
        let reason = match serde_json::from_slice(body) {
            Ok(Value::Array(calls)) => {
                return self
                    .handle_batch_serialized(calls, api_key_header, Some(client_ip))
                    .await;
            }
            Ok(call) => {
                let method = call["method"].as_str().unwrap_or_default().to_string();
                let response = self
                    .handle_call(call, api_key_header, Some(client_ip))
                    .await;
                return self.serialize_response_checked(response, &method);
            }
            Err(_) if body.trim_ascii().is_empty() => "Empty request body".to_string(),
            Err(e) => e.to_string(),
        };
        let error = JsonRpcError {
            code: RPC_PARSE_ERROR,
            message: format!("Parse error: {reason}"),
            data: None,
        };
        let error = self.refuse(error, Some(client_ip)).await;
        json!({ "jsonrpc": "2.0", "error": error, "id": null })
            .to_string()
            .into_bytes()
    }

    /// Answer one call, or say why it isn't a valid request.
    async fn handle_call(
        &self,
        call: Value,
        api_key_header: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
    ) -> JsonRpcResponse {
        let id = call
            .get("id")
            .filter(|id| id.is_string() || id.is_number())
            .cloned();
        // serde would also read an array as the fields in order.
        let request = if call.is_object() {
            serde_json::from_value(call).map_err(|e| e.to_string())
        } else {
            Err("not a JSON object".to_string())
        };
        let reason: String = match request {
            Ok(request) => {
                return self
                    .handle_request_with_timeout(request, api_key_header, client_ip)
                    .await;
            }
            // The reason can quote the call.
            Err(reason) => reason.chars().take(100).collect(),
        };
        let error = JsonRpcError {
            code: RPC_INVALID_REQUEST,
            message: format!("Invalid Request: {reason}"),
            data: None,
        };
        JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            result: None,
            error: Some(self.refuse(error, client_ip).await),
            id,
        }
    }

    /// Set metrics handle
    pub fn set_metrics(&mut self, metrics: crate::metrics::MetricsHandle) {
        self.metrics = Some(metrics);
    }

    // ============================================================================
    // Production Hardening Methods
    // ============================================================================

    /// The batch's responses in request order, `RPC_BATCH_CONCURRENCY` calls at a time.
    fn batch_responses<'a>(
        &'a self,
        calls: Vec<Value>,
        api_key_header: Option<&'a str>,
        client_ip: Option<std::net::IpAddr>,
    ) -> impl futures::Stream<Item = JsonRpcResponse> + 'a {
        use futures::StreamExt;
        futures::stream::iter(calls)
            .map(move |call| self.handle_call(call, api_key_header, client_ip))
            .buffered(RPC_BATCH_CONCURRENCY)
    }

    /// Handle a batch and serialize the reply, enforcing the limit on its calls and
    /// the response size limit on the batch as a whole.
    pub async fn handle_batch_serialized(
        &self,
        calls: Vec<Value>,
        api_key_header: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
    ) -> Vec<u8> {
        let error_bytes = |error: JsonRpcError| {
            let response = JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                result: None,
                error: Some(error),
                id: None,
            };
            serde_json::to_vec(&response).unwrap_or_else(|_| {
                br#"{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error"},"id":null}"#.to_vec()
            })
        };

        if calls.is_empty() || calls.len() > RPC_MAX_BATCH_SIZE {
            let (message, data) = if calls.is_empty() {
                ("Invalid Request: empty batch".to_string(), None)
            } else {
                (
                    format!("Batch too large, maximum {} requests", RPC_MAX_BATCH_SIZE),
                    Some(json!({ "received": calls.len(), "max": RPC_MAX_BATCH_SIZE })),
                )
            };
            let error = JsonRpcError {
                code: RPC_INVALID_REQUEST,
                message,
                data,
            };
            return error_bytes(self.refuse(error, client_ip).await);
        }
        let responses = self.batch_responses(calls, api_key_header, client_ip);
        match serialize_batch(responses, RPC_MAX_RESPONSE_SIZE).await {
            Ok(bytes) => bytes,
            Err(BatchTooLarge::Size(size)) => {
                warn!(
                    "RPC batch response exceeds limit: over {} bytes (max {})",
                    size, RPC_MAX_RESPONSE_SIZE
                );
                error_bytes(JsonRpcError {
                    code: -32000,
                    message: "Response too large".to_string(),
                    data: Some(json!({
                        "size_bytes": size,
                        "max_size_bytes": RPC_MAX_RESPONSE_SIZE
                    })),
                })
            }
            Err(BatchTooLarge::Serialize(e)) => error_bytes(JsonRpcError {
                code: RPC_INTERNAL_ERROR,
                message: "Failed to serialize response".to_string(),
                data: Some(json!({ "error": e })),
            }),
        }
    }

    /// Handle a single JSON-RPC request with timeout protection
    /// Reads get `RPC_READ_TIMEOUT_SECS`, writes `RPC_DEFAULT_TIMEOUT_SECS`.
    pub async fn handle_request_with_timeout(
        &self,
        request: JsonRpcRequest,
        api_key_header: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
    ) -> JsonRpcResponse {
        let method = request.method.clone();
        let request_id = request.id.clone();
        let timeout_duration = if is_read_method(&method) {
            Duration::from_secs(RPC_READ_TIMEOUT_SECS)
        } else {
            Duration::from_secs(RPC_DEFAULT_TIMEOUT_SECS)
        };

        let start = Instant::now();

        match tokio::time::timeout(
            timeout_duration,
            self.handle_request(request, api_key_header, client_ip),
        )
        .await
        {
            Ok(response) => {
                // Log slow requests
                let elapsed = start.elapsed();
                if elapsed > Duration::from_secs(RPC_SLOW_REQUEST_THRESHOLD_SECS) {
                    warn!(
                        "Slow RPC request: {} took {:.2}s",
                        method,
                        elapsed.as_secs_f64()
                    );
                } else if elapsed > Duration::from_secs(RPC_INFO_LOG_THRESHOLD_SECS) {
                    info!("RPC request: {} took {:.2}s", method, elapsed.as_secs_f64());
                }
                response
            }
            Err(_) => {
                warn!(
                    "RPC request timed out after {}s: {}",
                    timeout_duration.as_secs(),
                    method
                );
                // The dropped call never got to count itself
                self.rpc_errors_total.fetch_add(1, Ordering::Relaxed);
                JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32000,
                        message: format!("Request timed out after {}s", timeout_duration.as_secs()),
                        data: Some(json!({ "method": method })),
                    }),
                    id: request_id,
                }
            }
        }
    }

    /// Check if a serialized response exceeds the maximum size limit
    /// Returns the response bytes if valid, or an error response if too large
    pub fn check_response_size(
        &self,
        response: &JsonRpcResponse,
        method: &str,
    ) -> Result<Vec<u8>, JsonRpcError> {
        match serde_json::to_vec(response) {
            Ok(bytes) => {
                if bytes.len() > RPC_MAX_RESPONSE_SIZE {
                    warn!(
                        "RPC response exceeds 10MB limit for method {}: {} bytes",
                        method,
                        bytes.len()
                    );
                    Err(JsonRpcError {
                        code: -32000,
                        message: "Response too large".to_string(),
                        data: Some(json!({
                            "method": method,
                            "size_bytes": bytes.len(),
                            "max_size_bytes": RPC_MAX_RESPONSE_SIZE
                        })),
                    })
                } else {
                    Ok(bytes)
                }
            }
            Err(e) => {
                warn!("Failed to serialize response for method {}: {}", method, e);
                Err(JsonRpcError {
                    code: RPC_INTERNAL_ERROR,
                    message: "Failed to serialize response".to_string(),
                    data: Some(json!({ "error": e.to_string() })),
                })
            }
        }
    }

    /// Serialize a response with size checking
    /// Returns the serialized bytes or an error response serialized to bytes
    pub fn serialize_response_checked(&self, response: JsonRpcResponse, method: &str) -> Vec<u8> {
        match self.check_response_size(&response, method) {
            Ok(bytes) => bytes,
            Err(size_error) => {
                // Return an error response instead
                let error_response = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    result: None,
                    error: Some(size_error),
                    id: response.id,
                };
                serde_json::to_vec(&error_response).unwrap_or_else(|_| {
                    br#"{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error"},"id":null}"#.to_vec()
                })
            }
        }
    }

    /// Get health status information for the /_health endpoint
    /// Returns a JSON Value with node status information
    pub async fn get_health_status(&self) -> Value {
        // Get blockchain height (lock-free via cached atomic)
        let block_height = self
            .blockchain_cached_block_number
            .load(std::sync::atomic::Ordering::Relaxed);

        // Get peer count from network manager if available
        let peer_count = if let Some(ref network_mgr) = self.network_manager {
            // peer_count() is synchronous and returns usize
            network_mgr.peer_count()
        } else {
            0
        };

        // Get mining status from mining manager if available
        let is_mining = if let Some(ref mining_mgr) = self.mining_manager {
            // is_mining() returns &Arc<RwLock<bool>>, so we need to read it
            *mining_mgr.is_mining().read().await
        } else {
            false
        };

        json!({
            "status": "ok",
            "block_height": block_height,
            "peer_count": peer_count,
            "mining": is_mining,
            "version": env!("CARGO_PKG_VERSION"),
        })
    }

    /// Handle JSON-RPC request
    ///
    /// # Arguments
    /// * `request` - The JSON-RPC request
    /// * `api_key_header` - Optional API key from HTTP header (X-API-Key)
    /// * `client_ip` - Optional client IP address for the rate limits
    pub async fn handle_request(
        &self,
        request: JsonRpcRequest,
        api_key_header: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
    ) -> JsonRpcResponse {
        let response = self
            .answer_request(request, api_key_header, client_ip)
            .await;
        if response.error.is_some() {
            // Increment RPC error counter for metrics
            self.rpc_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        response
    }

    async fn answer_request(
        &self,
        request: JsonRpcRequest,
        api_key_header: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
    ) -> JsonRpcResponse {
        // Generate trace ID for observability (atomic u64 counter for efficiency)
        let trace_id = self.trace_id_counter.fetch_add(1, Ordering::Relaxed);
        let start = Instant::now();
        let method = request.method.clone();
        let client_addr_or_unknown = client_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        debug!(
            "[RPC:{}] {} from {}",
            trace_id, method, client_addr_or_unknown
        );

        // Increment RPC request counter for metrics
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);

        // Before the key check, so calls with a wrong key are limited too.
        if let Err(error) = self.check_rate_limit(client_ip).await {
            return JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                result: None,
                error: Some(error),
                id: request.id,
            };
        }

        // Check authentication if required
        if self.requires_auth(&request.method) {
            if !self.verify_api_key(&request, api_key_header) {
                return JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    result: None,
                    error: Some(JsonRpcError {
                        code: RPC_UNAUTHORIZED,
                        message: "Unauthorized: Invalid or missing API key".to_string(),
                        data: Some(Value::String(
                            "Provide API key via X-API-Key header".to_string(),
                        )),
                    }),
                    id: request.id,
                };
            }
        }

        // Transaction submission rate limiting (100 tx/min per IP by default)
        // Applied specifically to eth_sendRawTransaction and irondag_sendRawTransaction
        if matches!(
            request.method.as_str(),
            "eth_sendRawTransaction" | "irondag_sendRawTransaction"
        ) {
            if let (Some(ref limiter), Some(ip)) = (&self.tx_submission_rate_limiter, client_ip) {
                if !limiter.try_acquire(ip).await {
                    return JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32005,
                            message: "Transaction submission rate limit exceeded".to_string(),
                            data: None,
                        }),
                        id: request.id,
                    };
                }
            }
        }

        if request.jsonrpc != "2.0" {
            return JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                result: None,
                error: Some(JsonRpcError {
                    code: -32600,
                    message: "Invalid Request".to_string(),
                    data: None,
                }),
                id: request.id,
            };
        }

        let result = match request.method.as_str() {
            "eth_getBalance" => self.eth_get_balance(request.params).await,
            "eth_getTransactionCount" => self.eth_get_transaction_count(request.params).await,
            "eth_getBlockByNumber" => self.eth_get_block_by_number(request.params).await,
            "eth_getBlockByHash" => self.eth_get_block_by_hash(request.params).await,
            "eth_getTransactionByHash" => self.eth_get_transaction_by_hash(request.params).await,
            "eth_sendTransaction" | "eth_sendRawTransaction" => Err(ecdsa_refused()),
            "eth_blockNumber" => self.eth_block_number().await,
            "eth_getBlockTransactionCountByNumber" => {
                self.eth_get_block_transaction_count_by_number(request.params)
                    .await
            }
            "net_peerCount" => self.net_peer_count().await,
            "net_version" => Ok(Value::String(self.chain_id.to_string())), // Network version (chain ID as string)
            "eth_chainId" => Ok(Value::String(format!("0x{:x}", self.chain_id))), // Chain ID in hex
            "eth_gasPrice" => self.eth_gas_price().await,
            "eth_syncing" => Ok(self.eth_syncing()),
            "eth_feeHistory" => self.eth_fee_history(request.params).await,
            "eth_maxPriorityFeePerGas" => self.eth_max_priority_fee_per_gas().await,
            "irondag_getDagStats" => self.irondag_get_dag_stats().await,
            "irondag_getBlueScore" => self.irondag_get_blue_score(request.params).await,
            "irondag_getTps" => self.irondag_get_tps(request.params).await,
            "irondag_getBlocksByStream" => self.irondag_get_blocks_by_stream(request.params).await,
            "irondag_getStreamCounts" => self.irondag_get_stream_counts().await,
            "irondag_getNetworkHealth" => self.irondag_get_network_health().await,
            "eth_getCode" => self.eth_get_code(request.params).await,
            "eth_estimateGas" => self.eth_estimate_gas(request.params).await,
            "eth_call" => self.eth_call(request.params).await,
            "eth_getStorageAt" => self.eth_get_storage_at(request.params).await,
            "eth_getTransactionReceipt" => self.eth_get_transaction_receipt(request.params).await,
            "eth_getLogs" => self.eth_get_logs(request.params).await,
            "irondag_getFairnessMetrics" => self.irondag_get_fairness_metrics(request.params).await,
            "irondag_getOrderingPolicy" => self.irondag_get_ordering_policy().await,
            "irondag_setOrderingPolicy" => self.irondag_set_ordering_policy(request.params).await,
            "irondag_getMevMetrics" => self.irondag_get_mev_metrics(request.params).await,
            "irondag_getBlockFairness" => self.irondag_get_block_fairness(request.params).await,
            "irondag_getAddressTransactions" => {
                self.irondag_get_address_transactions(request.params).await
            }
            // Removed: the node never holds account secrets. Keys are generated and
            // transactions signed client-side, then submitted as raw transactions.
            "irondag_generatePqAccount"
            | "irondag_exportPqKey"
            | "irondag_importPqKey"
            | "irondag_createPqTransaction" => Err(JsonRpcError {
                code: -32601,
                message: CLIENT_SIDE_KEYS_MESSAGE.to_string(),
                data: None,
            }),
            "irondag_getPqAccountType" => self.irondag_get_pq_account_type(request.params).await,
            "irondag_startMining" => self.irondag_start_mining(request.params).await,
            "irondag_stopMining" => self.irondag_stop_mining(request.params).await,
            "irondag_getMiningStatus" => self.irondag_get_mining_status().await,
            "irondag_getMiningDashboard" => self.irondag_get_mining_dashboard(request.params).await,
            "irondag_getNodeStatus" => self.irondag_get_node_status().await,
            "irondag_sendRawTransaction" => self.irondag_send_raw_transaction(request.params).await,
            // Time-locked transactions
            "irondag_createTimeLockedTransaction" => {
                self.irondag_create_time_locked_transaction(request.params)
                    .await
            }
            "irondag_getTimeLockedTransactions" => {
                self.irondag_get_time_locked_transactions(request.params)
                    .await
            }
            // Multi-Signature Operations
            // Removed: the Ed25519 multisig path was never wired to consensus, and
            // consensus refuses multisig transactions until a post-quantum design lands.
            "irondag_createMultisigTransaction"
            | "irondag_addMultisigSignature"
            | "irondag_getPendingMultisigTransactions"
            | "irondag_validateMultisigTransaction" => Err(JsonRpcError {
                code: -32601,
                message: "Multisig is not supported pending a post-quantum design".to_string(),
                data: None,
            }),
            // Snapshot Operations
            "irondag_createSnapshot" => self.irondag_create_snapshot(request.params).await,
            "irondag_listSnapshots" => self.irondag_list_snapshots(request.params).await,
            "irondag_getSnapshotInfo" => self.irondag_get_snapshot_info(request.params).await,
            "irondag_restoreSnapshot" => {
                self.irondag_restore_snapshot(request.params, api_key_header)
                    .await
            }
            // Testnet Faucet
            "irondag_faucet" => self.irondag_faucet(request.params).await,
            _ => Err(JsonRpcError {
                code: -32601,
                message: format!("Method not found: {}", request.method),
                data: None,
            }),
        };

        // A failed read can look like an empty account, so no answer from a failed
        // database goes out. The node is stopping.
        let result = match self.database.as_ref().and_then(|db| db.failure()) {
            Some(_) => Err(rpc_error(
                RPC_RESOURCE_UNAVAILABLE,
                "The node's database failed",
            )),
            None => result,
        };

        let response = match result {
            Ok(value) => JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                result: Some(value),
                error: None,
                id: request.id,
            },
            Err(error) => JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                result: None,
                error: Some(error),
                id: request.id,
            },
        };

        debug!("[RPC:{}] completed in {:?}", trace_id, start.elapsed());
        response
    }

    // =========================================================================
    // === ETHEREUM STANDARD METHODS ==========================================
    // =========================================================================
    // These methods provide compatibility with Ethereum JSON-RPC APIs.
    // They are used by tools like Metamask, ethers.js, and web3.py.
    // =========================================================================

    /// Set mining manager for fairness metrics
    pub fn set_mining_manager(&mut self, mining_manager: Arc<crate::mining::MiningManager>) {
        self.mining_manager = Some(mining_manager);
    }

    /// Set network manager for peer info
    pub fn set_network_manager(&mut self, network_manager: Arc<crate::network::NetworkManager>) {
        self.network_manager = Some(network_manager);
    }

    /// Get total RPC requests processed (for metrics)
    pub fn get_rpc_requests_total(&self) -> u64 {
        self.rpc_requests_total.load(Ordering::Relaxed)
    }

    /// Get total RPC errors (for metrics)
    pub fn get_rpc_errors_total(&self) -> u64 {
        self.rpc_errors_total.load(Ordering::Relaxed)
    }
}

// Note: parse_address and parse_hash are now defined at the top of this file
// with full validation support

/// The folder that holds snapshots, in the node's data directory (`set_data_dir`).
const SNAPSHOT_DIR: &str = "snapshots";

/// The snapshot methods only ever use the node's own snapshots folder. A caller
/// once chose the folder (createSnapshot, listSnapshots) or the file
/// (getSnapshotInfo), which let an API key holder write, list and open files
/// anywhere the node process could.
fn refuse_snapshot_directory(params: &Option<Value>) -> Result<(), JsonRpcError> {
    let asks_for_directory = params
        .as_ref()
        .and_then(|p| p.as_object())
        .is_some_and(|obj| obj.contains_key("directory"));
    if asks_for_directory {
        return Err(JsonRpcError {
            code: RPC_INVALID_PARAMS,
            message: "Snapshots are always kept in the node's snapshots folder; \
                      the directory parameter is not accepted"
                .to_string(),
            data: None,
        });
    }
    Ok(())
}

/// A snapshot file name as listSnapshots returns it: letters, digits, `_`, `-`
/// and `.`, ending in `.snapshot`, not starting with `.`. No folders, drive
/// letters or `..`, so joining it to the snapshots folder stays inside it.
fn snapshot_file_name(name: &str) -> Result<&str, JsonRpcError> {
    let valid = name.len() <= 128
        && name.ends_with(".snapshot")
        && name.len() > ".snapshot".len()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if valid {
        Ok(name)
    } else {
        Err(JsonRpcError {
            code: RPC_INVALID_PARAMS,
            message: "Expected a snapshot file name from irondag_listSnapshots, \
                      such as snapshot_block_12_time_1700000000.snapshot"
                .to_string(),
            data: None,
        })
    }
}

/// The block a block-number parameter names: a hex number, or `latest`, `pending`,
/// `finalized` or `safe`. `latest` is the applied tip, not the block count less
/// one: in the DAG several blocks share a number, so the count runs ahead of it.
/// `finalized` is looked up by hash for the same reason, and has no fallback to
/// `latest` (the explorer needs a distinct finalized height).
fn block_for_param(
    blockchain: &Blockchain,
    param: &str,
) -> Result<Option<crate::blockchain::Block>, JsonRpcError> {
    Ok(match param {
        "latest" | "pending" => blockchain.get_latest_block(),
        "finalized" | "safe" => match blockchain.get_finalized_block_hash() {
            Ok(Some(hash)) => blockchain.get_block_by_hash(&hash),
            _ => None,
        },
        number => blockchain.get_block_by_number(parse_hex_number(number)?),
    })
}

/// The block number a block-range parameter names: a hex number or a tag, `latest`
/// when it is left out. A hex number need not have a block.
fn block_number_for_param(
    blockchain: &Blockchain,
    param: Option<&Value>,
) -> Result<u64, JsonRpcError> {
    let tag = match param {
        None | Some(Value::Null) => "latest",
        Some(value) => value
            .as_str()
            .ok_or_else(|| invalid_param_error("block number"))?,
    };
    match tag {
        "earliest" => Ok(0),
        "latest" | "pending" | "finalized" | "safe" => block_for_param(blockchain, tag)?
            .map(|block| block.header.block_number)
            .ok_or_else(|| rpc_error(RPC_BLOCK_NOT_FOUND, &format!("No {tag} block yet"))),
        number => parse_hex_number(number),
    }
}

/// The block numbers an `eth_getLogs` call searches: `from` to `to`, up to the latest
/// block. Empty when `from` is above that, since an app that polls asks for blocks
/// that aren't here yet.
fn log_range(from: u64, to: u64, latest: u64) -> Result<std::ops::Range<u64>, JsonRpcError> {
    if from > latest {
        return Ok(0..0);
    }
    if from > to {
        return Err(rpc_error(RPC_INVALID_PARAMS, "fromBlock is above toBlock"));
    }
    let end = to.min(latest).saturating_add(1);
    if end - from > MAX_LOG_BLOCKS {
        let message = format!(
            "The range holds {} block numbers; one call searches at most {MAX_LOG_BLOCKS}",
            end - from
        );
        return Err(rpc_error(RPC_INVALID_PARAMS, &message));
    }
    Ok(from..end)
}

/// Which logs an `eth_getLogs` call asks for.
struct LogFilter {
    /// Contracts whose logs match. Empty matches every contract.
    addresses: Vec<Address>,
    /// For each topic position, the values that match. Empty matches any value, but
    /// the log must have a topic there.
    topics: Vec<Vec<Hash>>,
}

impl LogFilter {
    fn parse(filter: &serde_json::Map<String, Value>) -> Result<Self, JsonRpcError> {
        let topics = match filter.get("topics") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(positions)) if positions.len() <= 4 => positions
                .iter()
                .map(|position| one_or_many(Some(position), "topics", parse_hash))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(invalid_param_error("topics")),
        };
        Ok(Self {
            addresses: one_or_many(filter.get("address"), "address", parse_address)?,
            topics,
        })
    }

    fn matches(&self, log: &crate::evm::EvmLog) -> bool {
        (self.addresses.is_empty() || self.addresses.contains(&log.address))
            && self.topics.len() <= log.topics.len()
            && self
                .topics
                .iter()
                .zip(&log.topics)
                .all(|(wanted, topic)| wanted.is_empty() || wanted.contains(&Hash(*topic)))
    }
}

/// A filter field that is left out or null (no values), one string, or a list.
fn one_or_many<T>(
    value: Option<&Value>,
    name: &str,
    parse: fn(&str) -> Result<T, JsonRpcError>,
) -> Result<Vec<T>, JsonRpcError> {
    let values = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(values)) => values.as_slice(),
        Some(value) => std::slice::from_ref(value),
    };
    if values.len() > MAX_LOG_FILTER_VALUES {
        return Err(rpc_error(
            RPC_INVALID_PARAMS,
            &format!("Too many values in {name}: at most {MAX_LOG_FILTER_VALUES}"),
        ));
    }
    values
        .iter()
        .map(|value| parse(value.as_str().ok_or_else(|| invalid_param_error(name))?))
        .collect()
}

/// A log as `eth_getLogs` and `eth_getTransactionReceipt` return it.
fn log_to_json(block_number: u64, block_hash: &Hash, log: &crate::blockchain::BlockLog) -> Value {
    json!({
        "address": format!("0x{}", hex::encode(log.log.address)),
        "topics": log.log.topics.iter().map(|t| format!("0x{}", hex::encode(t))).collect::<Vec<_>>(),
        "data": format!("0x{}", hex::encode(&log.log.data)),
        "blockNumber": format!("0x{:x}", block_number),
        "transactionHash": format!("0x{}", hex::encode(log.tx_hash)),
        "transactionIndex": format!("0x{:x}", log.tx_index),
        "blockHash": format!("0x{}", hex::encode(block_hash)),
        "logIndex": format!("0x{:x}", log.log_index),
        "removed": false,
    })
}

/// Parse hex number string to u64
fn parse_hex_number(s: &str) -> Result<u64, JsonRpcError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s == "latest" || s == "pending" {
        // Would need blockchain access - for now return error
        return Err(JsonRpcError {
            code: -32602,
            message: "Block tags (latest/pending) not supported for this parameter".to_string(),
            data: None,
        });
    }

    u64::from_str_radix(s, 16).map_err(|_| JsonRpcError {
        code: -32602,
        message: "Invalid number format".to_string(),
        data: None,
    })
}

/// The transaction object `irondag_sendRawTransaction` takes. `value` and `fee`
/// may be JSON numbers, which hold at most `u64::MAX` wei (18.4 IDAG), or strings,
/// "0x" hex or decimal, for any u128. The desktop wallet sends a string only for
/// an amount a number cannot hold.
pub fn transaction_from_json(json: &Value) -> Result<Transaction, String> {
    let mut json = json.clone();
    let mut amounts: [Option<u128>; 2] = [None, None];
    if let Some(object) = json.as_object_mut() {
        for (amount, key) in amounts.iter_mut().zip(["value", "fee"]) {
            let Some(Value::String(text)) = object.get(key) else {
                continue;
            };
            let parsed = match text.strip_prefix("0x") {
                Some(hex) => u128::from_str_radix(hex, 16).ok(),
                None => text.parse().ok(),
            };
            *amount = Some(parsed.ok_or_else(|| format!("invalid {key} '{text}'"))?);
            object.insert(key.to_string(), Value::from(0u64));
        }
    }
    let mut tx: Transaction = serde_json::from_value(json).map_err(|e| e.to_string())?;
    if let Some(value) = amounts[0] {
        tx.value = value;
    }
    if let Some(fee) = amounts[1] {
        tx.fee = fee;
    }
    Ok(tx)
}

/// How many EVM calls (eth_call, gas estimates, gRPC v2 calls) run at once; the
/// rest wait for a slot.
/// shortcut: half the CPUs, fixed; make it a node setting if operators need to tune it.
fn evm_call_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        tokio::sync::Semaphore::new((cpus / 2).max(1))
    })
}

/// Why a simulated call has no result.
#[derive(Debug, PartialEq)]
pub(crate) enum SimulateError {
    /// The chain lock was not free in time.
    Busy,
    /// The EVM is not enabled on this node.
    NoEvm,
    /// State writes landed during every run, so each may have read two states.
    StateMoved,
}

/// Run a read-only EVM call on the latest state, under the next block's rules,
/// without holding the chain lock while it executes. A short read lock takes a
/// clone of the executor, the block environment and the transaction `build`
/// makes; the call then runs on a blocking thread. A block waiting to be applied
/// is not held up by it, and no async worker is tied up for the run.
///
/// Reads then go to the live database, so a block applied meanwhile could show
/// the call part of the old state and part of the new. The database's state write
/// count catches that: if it moved, the call runs again, three runs at most.
///
/// The call runs with this node's chain ID (what `CHAINID` returns), and its slot
/// in `evm_call_slots` is held by the blocking thread, so a caller that gives up
/// does not free the slot while the run goes on.
pub(crate) async fn simulate_off_lock(
    chain: &RwLock<Blockchain>,
    lock_timeout: Duration,
    build: impl Fn(&crate::evm::EvmTransactionExecutor) -> Transaction,
) -> Result<Result<crate::evm::ExecutionResult, crate::evm::SputnikFailure>, SimulateError> {
    for _ in 0..3 {
        let (executor, env, fork5, tx, before) = {
            let bc = tokio::time::timeout(lock_timeout, chain.read())
                .await
                .map_err(|_| SimulateError::Busy)?;
            let executor = match bc.evm_executor() {
                Some(executor) if bc.evm_enabled => executor.clone(),
                _ => return Err(SimulateError::NoEvm),
            };
            let env = bc.latest_evm_block_env().unwrap_or_else(|| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                crate::evm::BlockEnv::at(bc.latest_block_number(), now)
            });
            let mut tx = build(&executor);
            tx.chain_id = Some(bc.chain_id());
            let before = executor.state_writes();
            (executor, env, bc.next_block_is_fork5(), tx, before)
        };
        let slot = evm_call_slots()
            .acquire()
            .await
            .expect("the EVM call semaphore is never closed");
        let run = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let result = executor.execute_readonly(&tx, &env, fork5);
            (result, executor.state_writes())
        })
        .await;
        match run {
            Ok((result, after)) if after == before => return Ok(result),
            Ok(_) => continue,
            Err(e) => {
                let stopped = format!("EVM call stopped: {e}");
                return Ok(Err(crate::evm::SputnikFailure::refused(stopped)));
            }
        }
    }
    Err(SimulateError::StateMoved)
}

/// The call object of `eth_call` and `eth_estimateGas`.
struct CallFields {
    from: Address,
    to: Option<Address>,
    value: u128,
    data: Vec<u8>,
    gas: Option<u64>,
}

/// Read a call object. Every field is a hex string; a missing or null one is left out,
/// and any other type is an error, so a call never runs without what the caller gave.
fn parse_call(call: &serde_json::Map<String, Value>) -> Result<CallFields, JsonRpcError> {
    let field = |name: &str| match call.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(rpc_error(
            -32602,
            &format!("Invalid '{name}': expected a hex string"),
        )),
    };
    // Ethereum takes the data under either name and prefers `input`.
    let (input, data) = (field("input")?, field("data")?);
    let data = input.or(data).unwrap_or("0x");
    let (gas, gas_limit) = (field("gas")?, field("gasLimit")?);
    let gas = gas.or(gas_limit).map(parse_hex_u128).transpose()?;
    Ok(CallFields {
        from: field("from")?
            .map(parse_address)
            .transpose()?
            .unwrap_or(Address::zero()),
        to: field("to")?.map(parse_address).transpose()?,
        value: field("value")?
            .map(parse_hex_u128)
            .transpose()?
            .unwrap_or(0),
        data: hex::decode(data.strip_prefix("0x").unwrap_or(data))
            .map_err(|e| rpc_error(-32602, &format!("Invalid data hex: {e}")))?,
        gas: gas.map(|gas| u64::try_from(gas).unwrap_or(u64::MAX)),
    })
}

/// The gas limit to suggest for a call that ran, before the signature surcharge: what
/// it used plus a tenth, for state that changes before the block, and at least a transfer's.
fn gas_with_margin(result: &crate::evm::ExecutionResult) -> u64 {
    let used = result.gas_before_refund;
    used.saturating_add(used / 10).max(21_000)
}

/// The error for a simulated call that failed. A revert has Ethereum's code and the
/// contract's own data, which client libraries decode into the reason.
fn call_failed(failure: crate::evm::SputnikFailure) -> JsonRpcError {
    match failure.revert {
        Some(output) => JsonRpcError {
            code: RPC_EXECUTION_REVERTED,
            message: "execution reverted".to_string(),
            data: Some(Value::String(format!("0x{}", hex::encode(output)))),
        },
        None => rpc_error(
            -32000,
            &format!("Contract call failed: {}", failure.message),
        ),
    }
}

/// The answer to `eth_sendTransaction` and `eth_sendRawTransaction`, whatever they are
/// given. The first asks the node to sign, and it holds no keys. The second carries an
/// ECDSA signature, which the chain refuses.
fn ecdsa_refused() -> JsonRpcError {
    JsonRpcError {
        code: RPC_INVALID_TX,
        message: "IronDAG accepts only post-quantum signatures: sign with an IronDAG wallet \
                  and send the transaction with irondag_sendRawTransaction"
            .to_string(),
        data: None,
    }
}

/// Parse hex number string to u128
fn parse_hex_u128(s: &str) -> Result<u128, JsonRpcError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s == "latest" || s == "pending" {
        return Err(JsonRpcError {
            code: -32602,
            message: "Block tags (latest/pending) not supported for this parameter".to_string(),
            data: None,
        });
    }

    u128::from_str_radix(s, 16).map_err(|_| JsonRpcError {
        code: -32602,
        message: "Invalid number format".to_string(),
        data: None,
    })
}

/// The bloom filter of some logs, as Ethereum builds it: for each contract address and
/// topic, three of 2,048 bits, picked by its keccak256. Indexers use it to skip blocks
/// and receipts that can't hold the logs they want.
fn logs_bloom<'a>(logs: impl IntoIterator<Item = &'a crate::evm::EvmLog>) -> String {
    let mut bloom = [0u8; 256];
    for log in logs {
        let topics = log.topics.iter().map(|topic| topic.as_slice());
        for item in topics.chain([log.address.as_ref()]) {
            let hash = crate::types::keccak256(item);
            for i in [0, 2, 4] {
                let bit = usize::from(u16::from_be_bytes([hash.0[i], hash.0[i + 1]])) % 2048;
                bloom[255 - bit / 8] |= 1 << (bit % 8);
            }
        }
    }
    format!("0x{}", hex::encode(bloom))
}

/// A stored block as JSON, with the gas and logs its receipts give.
fn stored_block_to_json(blockchain: &Blockchain, b: &Block) -> Value {
    let logs = blockchain.block_logs(&b.hash);
    block_to_json(b, blockchain.block_gas_used(b), &logs)
}

/// Convert block to JSON
fn block_to_json(b: &Block, gas_used: u64, logs: &[crate::blockchain::BlockLog]) -> Value {
    // Map stream type to string
    let stream_type_str = match b.header.stream_type {
        crate::types::StreamType::StreamA => "A",
        crate::types::StreamType::StreamB => "B",
        crate::types::StreamType::StreamC => "C",
    };

    // The Merkle root the proof of work covers, together with the witness root
    let tx_hashes: Vec<Hash> = b.transactions.iter().map(|tx| tx.hash).collect();
    let transactions_root = crate::pow::calculate_transactions_root(&tx_hashes);

    // The block's coinbase, which every node pays (D2)
    let miner_value = format!("0x{}", hex::encode(b.header.coinbase));

    serde_json::json!({
        "number": format!("0x{:x}", b.header.block_number),
        "hash": format!("0x{}", hex::encode(b.hash)),
        "parentHash": b.header.parent_hashes.first()
            .map(|h| format!("0x{}", hex::encode(h)))
            .unwrap_or_else(|| "0x0000000000000000000000000000000000000000000000000000000000000000".to_string()),
        // DAG: Include ALL parent hashes for visualization
        "parentHashes": b.header.parent_hashes.iter()
            .map(|h| format!("0x{}", hex::encode(h)))
            .collect::<Vec<_>>(),
        "streamType": stream_type_str,
        "nonce": format!("0x{:016x}", b.header.nonce),
        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
        "logsBloom": logs_bloom(logs.iter().map(|log| &log.log)),
        "transactionsRoot": format!("0x{}", hex::encode(transactions_root)),
        // What the header commits (H-2): the state its selected parent left
        "stateRoot": format!("0x{}", hex::encode(b.header.state_root)),
        // Blocks commit no receipts
        "receiptsRoot": format!("0x{}", hex::encode(Hash::zero())),
        "miner": miner_value,
        "difficulty": format!("0x{:x}", b.header.difficulty),
        "totalDifficulty": format!("0x{:x}", b.header.cumulative_work),
        // The work the header commits (Fork 1): the block and its whole past
        "cumulativeWork": format!("0x{:x}", b.header.cumulative_work),
        "extraData": "0x",
        "size": format!("0x{:x}", b.encoded_size()),
        "gasLimit": format!("0x{:x}", crate::blockchain::MAX_BLOCK_GAS),
        "gasUsed": format!("0x{:x}", gas_used),
        "timestamp": format!("0x{:x}", b.header.timestamp),
        "transactions": b.transactions.iter().map(|tx| format!("0x{}", hex::encode(tx.hash))).collect::<Vec<_>>(),
        "uncles": [],
        "transactionCount": b.transactions.len(),
    })
}

/// The `to` of a transaction, or null for one that creates a contract.
fn recipient_to_json(tx: &Transaction) -> Value {
    if tx.to.is_zero() && !tx.data.is_empty() {
        return Value::Null;
    }
    Value::String(format!("0x{}", hex::encode(tx.to)))
}

/// Convert a transaction, at `index` in `block`, to JSON
fn tx_to_json(tx: &Transaction, block: &Block, index: usize) -> Value {
    let mut json = serde_json::json!({
        "hash": format!("0x{}", hex::encode(tx.hash)),
        "from": format!("0x{}", hex::encode(tx.from)),
        "to": recipient_to_json(tx),
        "value": format!("0x{:x}", tx.value),
        "gas": format!("0x{:x}", tx.gas_limit),
        // A transaction stores its total fee; gasPrice is per unit of gas, worked out
        // the same way as the receipt's effectiveGasPrice when no receipt is stored.
        "gasPrice": format!("0x{:x}", tx.fee / u128::from(tx.gas_limit.max(1))),
        "nonce": format!("0x{:x}", tx.nonce),
        "blockHash": format!("0x{}", hex::encode(block.hash)),
        "blockNumber": format!("0x{:x}", block.header.block_number),
        "transactionIndex": format!("0x{:x}", index),
        "input": format!("0x{}", hex::encode(&tx.data)),
    });

    // Add time-lock information if available
    if let Some(execute_at_block) = tx.execute_at_block {
        json["executeAtBlock"] = Value::String(format!("0x{:x}", execute_at_block));
        json["isTimeLocked"] = Value::Bool(true);
    }
    if let Some(execute_at_timestamp) = tx.execute_at_timestamp {
        json["executeAtTimestamp"] = Value::String(format!("0x{:x}", execute_at_timestamp));
        json["isTimeLocked"] = Value::Bool(true);
    }

    json
}

// ============================================================================
// TESTS: RPC Core Functionality (TEST-01)
// ============================================================================

#[cfg(test)]
mod tests;
