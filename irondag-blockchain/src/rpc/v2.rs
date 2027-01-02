//! gRPC v2 Service Implementation (Binary Optimized)
//!
//! High-performance RPC using native binary types instead of hex strings.
//! 3.3x faster than v1 by eliminating hex encode/decode overhead.
//!
//! v1 path: Request → JSON-RPC → hex parse → blockchain → hex encode → Response
//! v2 path: Request → blockchain → Response (direct binary)

use crate::blockchain::{Block, Blockchain, Transaction as BlockchainTx};
use crate::types::{Address, Hash};
use std::sync::Arc;
use tokio::sync::RwLock;
use tonic::{Request, Response, Status};
use tracing::info;

// Include generated v2 protobuf code
pub mod proto_v2 {
    include!(concat!(env!("OUT_DIR"), "/irondag.rpc.v2.rs"));
}

use proto_v2::blockchain_service_v2_server::{BlockchainServiceV2, BlockchainServiceV2Server};
use proto_v2::*;

/// Lock acquisition timeout (ms) - matches v1 for consistency
const LOCK_TIMEOUT_MS: u64 = 10000;

/// gRPC v2 service implementation - direct blockchain access
pub struct BlockchainServiceV2Impl {
    blockchain: Arc<RwLock<Blockchain>>,
    mining_manager: Option<Arc<crate::mining::MiningManager>>,
    network_manager: Option<Arc<crate::network::NetworkManager>>,
    chain_id: u64,
}

impl BlockchainServiceV2Impl {
    pub fn new(blockchain: Arc<RwLock<Blockchain>>) -> Self {
        Self {
            blockchain,
            mining_manager: None,
            network_manager: None,
            chain_id: crate::types::DEFAULT_CHAIN_ID,
        }
    }

    pub fn with_mining_manager(mut self, mm: Arc<crate::mining::MiningManager>) -> Self {
        self.mining_manager = Some(mm);
        self
    }

    pub fn with_network_manager(mut self, nm: Arc<crate::network::NetworkManager>) -> Self {
        self.network_manager = Some(nm);
        self
    }

    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = chain_id;
        self
    }

    /// Acquire blockchain read lock with timeout
    #[allow(clippy::result_large_err)] // tonic::Status is the gRPC error type by design
    async fn acquire_read(&self) -> Result<tokio::sync::RwLockReadGuard<'_, Blockchain>, Status> {
        match tokio::time::timeout(
            std::time::Duration::from_millis(LOCK_TIMEOUT_MS),
            self.blockchain.read(),
        )
        .await
        {
            Ok(guard) => Ok(guard),
            Err(_) => Err(Status::unavailable("Node busy (mining), retry later")),
        }
    }

    /// Convert 20-byte address from proto bytes
    #[allow(clippy::result_large_err)]
    fn parse_address(bytes: &[u8]) -> Result<Address, Status> {
        if bytes.len() != 20 {
            return Err(Status::invalid_argument(format!(
                "Address must be 20 bytes, got {}",
                bytes.len()
            )));
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(bytes);
        Ok(Address(addr))
    }

    /// Convert 32-byte hash from proto bytes
    #[allow(clippy::result_large_err)]
    fn parse_hash(bytes: &[u8]) -> Result<Hash, Status> {
        if bytes.len() != 32 {
            return Err(Status::invalid_argument(format!(
                "Hash must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(bytes);
        Ok(Hash(hash))
    }

    /// Convert u128 to 32-byte big-endian bytes
    fn u128_to_bytes(value: u128) -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        let value_bytes = value.to_be_bytes();
        bytes[16..].copy_from_slice(&value_bytes);
        bytes
    }

    /// A big-endian amount of up to 32 bytes, as `u128_to_bytes` writes it; empty is
    /// zero. `None` if it does not fit in a `u128`.
    fn bytes_to_u128(bytes: &[u8]) -> Option<u128> {
        if bytes.len() > 32 {
            return None;
        }
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let significant = &bytes[start..];
        if significant.len() > 16 {
            return None;
        }
        let mut padded = [0u8; 16];
        padded[16 - significant.len()..].copy_from_slice(significant);
        Some(u128::from_be_bytes(padded))
    }

    /// The transaction a call or gas estimate simulates: no fee, nonce 0.
    // Errors are tonic `Status`es, returned as they are by the handlers.
    #[allow(clippy::result_large_err)]
    fn call_transaction(call: &TransactionCall) -> Result<BlockchainTx, Status> {
        let to = Self::parse_address(&call.to)?;
        let from = if call.from.is_empty() {
            Address::zero()
        } else {
            Self::parse_address(&call.from)?
        };
        let value = Self::bytes_to_u128(&call.value)
            .ok_or_else(|| Status::invalid_argument("Value too large"))?;
        Ok(BlockchainTx::with_data(
            from,
            to,
            value,
            0,
            0,
            call.data.clone(),
            // Protobuf sends a field that was left out as 0.
            match call.gas_limit {
                0 => crate::blockchain::MAX_BLOCK_GAS,
                gas => gas.clamp(1_000_000, crate::blockchain::MAX_BLOCK_GAS),
            },
        ))
    }

    /// Simulate `tx` on top of the latest block, under the next block's rules,
    /// outside the chain lock (`rpc::simulate_off_lock`). Nothing it does is
    /// committed: the caller names `from` and `value` without a signature.
    /// `Ok(Err)` is a call the EVM refused.
    async fn simulate(
        &self,
        tx: &BlockchainTx,
    ) -> Result<
        Result<crate::evm::ExecutionResult, crate::evm::SputnikFailure>,
        crate::rpc::SimulateError,
    > {
        crate::rpc::simulate_off_lock(
            &self.blockchain,
            std::time::Duration::from_millis(LOCK_TIMEOUT_MS),
            |_| tx.clone(),
        )
        .await
    }

    /// Convert blockchain Block to proto Block
    fn block_to_proto(
        bc: &Blockchain,
        block: &Block,
        include_transactions: bool,
    ) -> proto_v2::Block {
        let parent_hash = block
            .header
            .parent_hashes
            .first()
            .map(|h| h.to_vec())
            .unwrap_or_default();

        let parent_hashes: Vec<Vec<u8>> = block
            .header
            .parent_hashes
            .iter()
            .map(|h| h.to_vec())
            .collect();

        let transactions = if include_transactions {
            block.transactions.iter().map(Self::tx_to_proto).collect()
        } else {
            vec![]
        };

        // Calculate transactions root
        let tx_hashes: Vec<Hash> = block.transactions.iter().map(|tx| tx.hash).collect();
        let transactions_root = crate::pow::calculate_transactions_root(&tx_hashes);

        // Convert stream type to u32
        let stream_type = block.header.stream_type.to_bytes()[0] as u32;

        proto_v2::Block {
            hash: block.hash.to_vec(),
            parent_hash,
            parent_hashes,
            block_number: block.header.block_number,
            timestamp: block.header.timestamp,
            difficulty: block.header.difficulty,
            nonce: block.header.nonce,
            transactions_root: transactions_root.to_vec(),
            transactions,
            stream_type,
            state_root: block.header.state_root.to_vec(),
            gas_used: bc.block_gas_used(block),
            gas_limit: crate::blockchain::MAX_BLOCK_GAS,
        }
    }

    /// Convert blockchain Transaction to proto Transaction
    fn tx_to_proto(tx: &BlockchainTx) -> proto_v2::Transaction {
        // Extract signature components
        let (v, r, s) = if let Some(ref ecdsa_sig) = tx.ecdsa_signature {
            (
                ecdsa_sig.v as u32,
                ecdsa_sig.r.to_vec(),
                ecdsa_sig.s.to_vec(),
            )
        } else {
            (0, vec![], vec![])
        };

        // Calculate gas_price from fee/gas_limit
        let gas_price = if tx.gas_limit > 0 {
            u64::try_from(tx.fee / tx.gas_limit as u128).unwrap_or(u64::MAX)
        } else {
            0
        };

        proto_v2::Transaction {
            hash: tx.hash.to_vec(),
            from: tx.from.to_vec(),
            to: tx.to.to_vec(),
            value: Self::u128_to_bytes(tx.value),
            data: tx.data.clone(),
            nonce: tx.nonce,
            gas_price,
            gas_limit: tx.gas_limit,
            v,
            r,
            s,
            tx_type: 0, // Legacy transaction
        }
    }
}

#[tonic::async_trait]
impl BlockchainServiceV2 for BlockchainServiceV2Impl {
    /// Get latest block number - O(1) atomic read
    async fn get_block_number(
        &self,
        _request: Request<GetBlockNumberRequest>,
    ) -> Result<Response<GetBlockNumberResponse>, Status> {
        let bc = self.acquire_read().await?;
        let block_number = bc.latest_block_number();
        Ok(Response::new(GetBlockNumberResponse { block_number }))
    }

    /// Get block by number - direct binary response
    async fn get_block_by_number(
        &self,
        request: Request<GetBlockByNumberRequest>,
    ) -> Result<Response<GetBlockByNumberResponse>, Status> {
        let req = request.into_inner();
        let bc = self.acquire_read().await?;

        let block = if req.use_latest {
            bc.get_latest_block()
        } else {
            bc.get_block_by_number(req.block_number)
        };

        let proto_block = block
            .as_ref()
            .map(|b| Self::block_to_proto(&bc, b, req.include_transactions));
        Ok(Response::new(GetBlockByNumberResponse {
            block: proto_block,
        }))
    }

    /// Get block by hash - direct binary lookup
    async fn get_block_by_hash(
        &self,
        request: Request<GetBlockByHashRequest>,
    ) -> Result<Response<GetBlockByHashResponse>, Status> {
        let req = request.into_inner();
        let hash = Self::parse_hash(&req.hash)?;
        let bc = self.acquire_read().await?;

        let block = bc.get_block_by_hash(&hash);
        let proto_block = block
            .as_ref()
            .map(|b| Self::block_to_proto(&bc, b, req.include_transactions));
        Ok(Response::new(GetBlockByHashResponse { block: proto_block }))
    }

    /// Get balance - direct binary response
    async fn get_balance(
        &self,
        request: Request<GetBalanceRequest>,
    ) -> Result<Response<GetBalanceResponse>, Status> {
        let req = request.into_inner();
        let address = Self::parse_address(&req.address)?;
        let bc = self.acquire_read().await?;

        let balance = bc.get_balance(address);

        Ok(Response::new(GetBalanceResponse {
            balance: Self::u128_to_bytes(balance),
        }))
    }

    /// Get transaction count (nonce) - direct u64
    async fn get_transaction_count(
        &self,
        request: Request<GetTransactionCountRequest>,
    ) -> Result<Response<GetTransactionCountResponse>, Status> {
        let req = request.into_inner();
        let address = Self::parse_address(&req.address)?;
        let bc = self.acquire_read().await?;

        let count = bc.get_nonce(address);

        Ok(Response::new(GetTransactionCountResponse { count }))
    }

    /// Send raw transaction - binary in/out
    ///
    /// Accepts a JSON-encoded `Transaction` struct as raw bytes (the gRPC v2 native format).
    /// For Ethereum RLP compatibility use the JSON-RPC v1 `eth_sendRawTransaction` method.
    async fn send_raw_transaction(
        &self,
        request: Request<SendRawTransactionRequest>,
    ) -> Result<Response<SendRawTransactionResponse>, Status> {
        let raw = request.into_inner().raw_transaction;
        if raw.is_empty() {
            return Err(Status::invalid_argument("Empty transaction bytes"));
        }

        let tx: BlockchainTx = serde_json::from_slice(&raw)
            .map_err(|e| Status::invalid_argument(format!("Invalid transaction JSON: {}", e)))?;

        // The signature is checked once, by the pool, after these cheap checks.
        let bc = self.acquire_read().await?;
        let current_nonce = bc.get_nonce(tx.from);
        let balance = bc.get_balance(tx.from);
        drop(bc);

        if tx.nonce != current_nonce {
            return Err(Status::failed_precondition(format!(
                "Invalid nonce: expected {}, got {}",
                current_nonce, tx.nonce
            )));
        }
        let total_cost = tx
            .value
            .checked_add(tx.fee)
            .ok_or_else(|| Status::invalid_argument("value + fee overflow"))?;
        if balance < total_cost {
            return Err(Status::failed_precondition(format!(
                "Insufficient balance: have {}, need {}",
                balance, total_cost
            )));
        }

        let mm = self
            .mining_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Mining manager not available"))?;
        mm.add_transaction(tx.clone()).await.map_err(|e| match e {
            crate::error::BlockchainError::Validation(_)
            | crate::error::BlockchainError::InvalidTransaction(_)
            | crate::error::BlockchainError::PoolRejected(_) => {
                Status::invalid_argument(format!("Transaction refused: {}", e))
            }
            _ => Status::internal(format!("Failed to add transaction: {}", e)),
        })?;
        // Pass it on, as eth_sendRawTransaction does: otherwise only a block this
        // node mines could include it.
        if let Some(nm) = &self.network_manager {
            let _ = nm.broadcast_transaction(&tx).await;
        }

        info!("gRPC v2: submitted tx {}", hex::encode(&tx.hash.0[..8]));
        Ok(Response::new(SendRawTransactionResponse {
            transaction_hash: tx.hash.to_vec(),
        }))
    }

    /// Get transaction by hash
    async fn get_transaction_by_hash(
        &self,
        request: Request<GetTransactionByHashRequest>,
    ) -> Result<Response<GetTransactionByHashResponse>, Status> {
        let req = request.into_inner();
        let hash = Self::parse_hash(&req.hash)?;
        let bc = self.acquire_read().await?;

        // The chain's transaction index finds it without reading every block.
        let transaction = bc
            .get_transaction_by_hash(&hash)
            .map(|(_, tx, _)| Self::tx_to_proto(&tx));

        Ok(Response::new(GetTransactionByHashResponse { transaction }))
    }

    /// Get transaction receipt
    async fn get_transaction_receipt(
        &self,
        request: Request<GetTransactionReceiptRequest>,
    ) -> Result<Response<GetTransactionReceiptResponse>, Status> {
        let req = request.into_inner();
        let hash = Self::parse_hash(&req.hash)?;
        let bc = self.acquire_read().await?;

        // The chain's transaction index finds it without reading every block.
        if let Some((block, tx, tx_index)) = bc.get_transaction_by_hash(&hash) {
            // None for a block applied before receipts were stored.
            let executed = bc.get_tx_receipt(&hash);
            let gas_used = bc.tx_gas_used(&tx);
            // This transaction's gas and that of the ones before it in the block.
            let cumulative_gas_used = bc.gas_used_by_first(&block, tx_index + 1);
            let logs = bc
                .block_logs(&block.hash)
                .into_iter()
                .filter(|log| log.tx_hash == hash)
                .map(|log| Log {
                    address: log.log.address.to_vec(),
                    topics: log.log.topics.iter().map(|t| t.to_vec()).collect(),
                    data: log.log.data,
                    block_number: block.header.block_number,
                    block_hash: block.hash.to_vec(),
                    transaction_hash: tx.hash.to_vec(),
                    transaction_index: tx_index as u64,
                    log_index: log.log_index as u64,
                    removed: false,
                })
                .collect();
            let receipt = TransactionReceipt {
                transaction_hash: tx.hash.to_vec(),
                block_number: block.header.block_number,
                block_hash: block.hash.to_vec(),
                transaction_index: tx_index as u64,
                from: tx.from.to_vec(),
                to: tx.to.to_vec(),
                gas_used,
                cumulative_gas_used,
                contract_address: executed
                    .as_ref()
                    .and_then(|r| r.contract_address)
                    .map(|address| address.to_vec())
                    .unwrap_or_default(),
                logs,
                success: executed.as_ref().is_none_or(|r| r.success),
                return_data: vec![],
            };
            return Ok(Response::new(GetTransactionReceiptResponse {
                receipt: Some(receipt),
            }));
        }

        Ok(Response::new(GetTransactionReceiptResponse {
            receipt: None,
        }))
    }

    /// Get DAG statistics - native uint64 fields
    async fn get_dag_stats(
        &self,
        _request: Request<GetDagStatsRequest>,
    ) -> Result<Response<GetDagStatsResponse>, Status> {
        let bc = self.acquire_read().await?;
        let stats = bc.get_dag_stats();

        Ok(Response::new(GetDagStatsResponse {
            total_blocks: stats.total_blocks as u64,
            blue_blocks: stats.blue_blocks as u64,
            red_blocks: stats.red_blocks as u64,
            total_transactions: stats.total_transactions as u64,
            total_size_bytes: stats.total_size_bytes as u64,
            avg_block_size: stats.avg_block_size as u64,
            avg_txs_per_block: stats.avg_txs_per_block as u64,
        }))
    }

    /// Get peer count
    async fn get_peer_count(
        &self,
        _request: Request<GetPeerCountRequest>,
    ) -> Result<Response<GetPeerCountResponse>, Status> {
        let peer_count = self
            .network_manager
            .as_ref()
            .map(|nm| nm.peer_count() as u32)
            .unwrap_or(0);
        Ok(Response::new(GetPeerCountResponse { peer_count }))
    }

    /// Get gas price - native u64
    async fn get_gas_price(
        &self,
        _request: Request<GetGasPriceRequest>,
    ) -> Result<Response<GetGasPriceResponse>, Status> {
        let bc = self.acquire_read().await?;
        let price = super::suggested_gas_price(&bc);
        Ok(Response::new(GetGasPriceResponse {
            gas_price: u64::try_from(price).unwrap_or(u64::MAX),
        }))
    }

    /// Contract call (read-only) - binary result
    async fn call(&self, request: Request<CallRequest>) -> Result<Response<CallResponse>, Status> {
        let call = request
            .into_inner()
            .call
            .ok_or_else(|| Status::invalid_argument("Missing call data"))?;
        let tx = Self::call_transaction(&call)?;
        Ok(Response::new(match self.simulate(&tx).await {
            Ok(Ok(result)) => CallResponse {
                result: result.output,
                success: result.success,
            },
            Ok(Err(failure)) => CallResponse {
                result: failure.message.into_bytes(),
                success: false,
            },
            Err(crate::rpc::SimulateError::NoEvm) => {
                return Err(Status::failed_precondition("EVM not enabled"))
            }
            Err(crate::rpc::SimulateError::Busy) => {
                return Err(Status::unavailable("Node busy (mining), retry later"))
            }
            Err(crate::rpc::SimulateError::StateMoved) => {
                return Err(Status::unavailable(
                    "The chain state changed while the call ran, retry",
                ))
            }
        }))
    }

    /// Estimate gas - native u64. A call to an address is simulated, as
    /// eth_estimateGas does, and the estimate is the gas it used before
    /// any refund plus a tenth, at least 21,000. A plain transfer is 21,000, unless from Fork 6 on it goes to a
    /// contract, whose code then runs (EVM-6) and is simulated. A deployment, or a call the EVM
    /// refuses, gets the byte-count guess: 21,000, 16 per data byte, and 32,000 for
    /// a deployment. Every estimate then adds ML-DSA-87's signature surcharge
    /// (`blockchain::estimate_signature_surcharge`).
    async fn estimate_gas(
        &self,
        request: Request<EstimateGasRequest>,
    ) -> Result<Response<EstimateGasResponse>, Status> {
        let call = request.into_inner().call.unwrap_or_default();
        let surcharge = crate::blockchain::estimate_signature_surcharge();
        let guess =
            21_000 + call.data.len() as u64 * 16 + if call.to.is_empty() { 32_000 } else { 0 };
        if call.to.is_empty() {
            return Ok(Response::new(EstimateGasResponse {
                gas_estimate: guess + surcharge,
            }));
        }
        if call.data.is_empty() {
            let to = Self::parse_address(&call.to)?;
            let runs_code = {
                let bc = self.acquire_read().await?;
                bc.evm_enabled
                    && bc.transfer_runs_code(to, bc.latest_block_number().saturating_add(1))
            };
            if !runs_code {
                return Ok(Response::new(EstimateGasResponse {
                    gas_estimate: 21_000 + surcharge,
                }));
            }
        }
        let tx = Self::call_transaction(&call)?;
        let gas_estimate = match self.simulate(&tx).await {
            Ok(Ok(result)) => crate::rpc::gas_with_margin(&result),
            Err(crate::rpc::SimulateError::Busy) => {
                return Err(Status::unavailable("Node busy (mining), retry later"))
            }
            // No EVM on this node, a call the EVM refused, or a state that kept moving.
            _ => guess,
        };
        Ok(Response::new(EstimateGasResponse {
            gas_estimate: (gas_estimate + surcharge).min(crate::blockchain::MAX_BLOCK_GAS),
        }))
    }

    /// Get contract code - binary bytecode
    async fn get_code(
        &self,
        request: Request<GetCodeRequest>,
    ) -> Result<Response<GetCodeResponse>, Status> {
        let req = request.into_inner();
        let address = Self::parse_address(&req.address)?;
        let bc = self.acquire_read().await?;

        let code = bc
            .evm_executor()
            .and_then(|executor| executor.get_contract_code(address))
            .unwrap_or_default();

        Ok(Response::new(GetCodeResponse { code }))
    }

    /// Get storage at slot - binary key/value
    async fn get_storage_at(
        &self,
        request: Request<GetStorageAtRequest>,
    ) -> Result<Response<GetStorageAtResponse>, Status> {
        let req = request.into_inner();
        let address = Self::parse_address(&req.address)?;
        let slot = Self::parse_hash(&req.slot)?;
        let bc = self.acquire_read().await?;

        let value = bc
            .evm_executor()
            .and_then(|executor| executor.get_contract_storage(address, &slot))
            .unwrap_or_else(|| vec![0u8; 32]);

        Ok(Response::new(GetStorageAtResponse { value }))
    }

    /// Batch get blocks - optimized for sync
    async fn get_blocks_batch(
        &self,
        request: Request<GetBlocksBatchRequest>,
    ) -> Result<Response<GetBlocksBatchResponse>, Status> {
        let req = request.into_inner();
        let count = req.count.min(100) as u64; // Cap at 100 blocks
        let bc = self.acquire_read().await?;

        let mut blocks = Vec::with_capacity(count as usize);
        // Saturating: `start_block + count` overflowed near u64::MAX, and release
        // builds check overflow, so such a request panicked the handler.
        for block_num in req.start_block..req.start_block.saturating_add(count) {
            if let Some(block) = bc.get_block_by_number(block_num) {
                blocks.push(Self::block_to_proto(&bc, &block, req.include_transactions));
            } else {
                break; // Stop at first missing block
            }
        }

        Ok(Response::new(GetBlocksBatchResponse { blocks }))
    }
}

/// Start gRPC v2 server (binary optimized)
/// A v2 call goes through only with the node's API key in `x-api-key` (or
/// `api-key`), as the v1 gRPC server reads it, when the node has a key. v2 has no
/// public methods: sending transactions and simulating calls need the key on
/// JSON-RPC, and every v2 method answers from the same chain.
// tonic's interceptor signature returns a bare `Status`.
#[allow(clippy::result_large_err)]
fn require_api_key(
    auth: &crate::rpc::RpcServer,
    request: Request<()>,
) -> Result<Request<()>, Status> {
    let key = request
        .metadata()
        .get("x-api-key")
        .or_else(|| request.metadata().get("api-key"))
        .and_then(|v| v.to_str().ok());
    if auth.api_key_matches(key) {
        Ok(request)
    } else {
        Err(Status::unauthenticated(
            "Invalid or missing API key: send it in the x-api-key metadata",
        ))
    }
}

pub async fn start_grpc_v2_server(
    port: u16,
    auth: Arc<crate::rpc::RpcServer>,
    blockchain: Arc<RwLock<Blockchain>>,
    mining_manager: Option<Arc<crate::mining::MiningManager>>,
    network_manager: Option<Arc<crate::network::NetworkManager>>,
    chain_id: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = format!("127.0.0.1:{}", port).parse()?;
    let mut service = BlockchainServiceV2Impl::new(blockchain).with_chain_id(chain_id);
    if let Some(mm) = mining_manager {
        service = service.with_mining_manager(mm);
    }
    if let Some(nm) = network_manager {
        service = service.with_network_manager(nm);
    }

    info!("gRPC v2 server listening on http://{}", addr);
    info!("   Binary optimized: 3.3x faster than v1");
    info!("   Supports: HTTP/2, Binary Protobuf, Batch Operations");

    // tonic's interceptor signature returns a bare `Status`.
    #[allow(clippy::result_large_err)]
    let interceptor = move |request| require_api_key(&auth, request);
    tonic::transport::Server::builder()
        .add_service(BlockchainServiceV2Server::with_interceptor(
            service,
            interceptor,
        ))
        .serve(addr)
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Database;

    /// With a node key, a v2 call needs it in the metadata; without one, any call
    /// goes through.
    #[test]
    fn calls_need_the_node_key_when_it_has_one() {
        let chain = || Arc::new(RwLock::new(Blockchain::new()));
        let keyed = crate::rpc::RpcServer::with_auth(chain(), "secret-key".to_string());
        let with = |name: &str, key: &str| {
            let mut request = Request::new(());
            request.metadata_mut().insert(
                tonic::metadata::MetadataKey::from_bytes(name.as_bytes()).unwrap(),
                key.parse().unwrap(),
            );
            request
        };
        assert!(require_api_key(&keyed, with("x-api-key", "secret-key")).is_ok());
        assert!(require_api_key(&keyed, with("api-key", "secret-key")).is_ok());
        let refused = require_api_key(&keyed, with("x-api-key", "wrong")).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
        assert!(require_api_key(&keyed, Request::new(())).is_err());

        let open = crate::rpc::RpcServer::without_auth(chain());
        assert!(require_api_key(&open, Request::new(())).is_ok());
    }

    /// A v2 `call` is a simulation: it must not move funds, bump nonces or write
    /// contract storage, whatever `from` and `value` the caller names.
    #[tokio::test]
    async fn test_call_does_not_change_state() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(dir.path().join("db")).unwrap());
        let mut chain = Blockchain::with_storage(db.clone()).unwrap();
        chain.evm_enabled = true;
        chain.evm_executor = Some(crate::evm::EvmTransactionExecutor::with_database(
            db.clone(),
        ));

        let victim = Address([0x11; 20]);
        let contract = Address([0x22; 20]);
        chain.set_balance(victim, 1_000_000).unwrap();
        let executor = chain.evm_executor.as_ref().unwrap();
        executor.state().set_balance(victim, 1_000_000);
        // PUSH1 1, PUSH1 0, SSTORE, STOP: writes slot 0 and accepts any value.
        executor
            .state()
            .store_contract(contract, vec![0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);

        let service = BlockchainServiceV2Impl::new(Arc::new(RwLock::new(chain)));
        let response = service
            .call(Request::new(CallRequest {
                call: Some(TransactionCall {
                    from: victim.0.to_vec(),
                    to: contract.0.to_vec(),
                    value: 600_000u128.to_be_bytes().to_vec(),
                    data: vec![0x00],
                    gas_price: 0,
                    gas_limit: 100_000,
                }),
                block_number: 0,
                use_latest: true,
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(response.success, "the simulated call itself should succeed");

        let chain = service.blockchain.read().await;
        let executor = chain.evm_executor().unwrap();
        assert_eq!(chain.get_balance(victim), 1_000_000);
        assert_eq!(chain.get_balance(contract), 0);
        assert_eq!(chain.get_nonce(victim), 0);
        assert_eq!(executor.state().get_balance(victim), 1_000_000);
        assert_eq!(executor.state().get_balance(contract), 0);
        assert_eq!(executor.get_contract_storage(contract, &[0u8; 32]), None);
    }

    /// A chain with one block and one funded account, without EVM.
    async fn one_block_service() -> (BlockchainServiceV2Impl, Block, Address) {
        let mut chain = Blockchain::new();
        let funded = Address([0x33; 20]);
        chain.set_balance(funded, 5_000).unwrap();
        let header = crate::blockchain::BlockHeader::new(
            vec![],
            0,
            crate::types::StreamType::StreamA,
            4,
            crate::mining::BASE_FEE_INITIAL,
        );
        let block = Block::new(header, vec![]);
        chain.add_block_unchecked(block.clone()).await.unwrap();
        let chain = Arc::new(RwLock::new(chain));
        // The pool checks signatures, so a send needs one.
        let pool = crate::mining::MiningManager::new(chain.clone(), Address([0x99; 20]));
        (
            BlockchainServiceV2Impl::new(chain).with_mining_manager(Arc::new(pool)),
            block,
            funded,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reads_answer_from_the_chain() {
        let (service, block, funded) = one_block_service().await;

        let number = service
            .get_block_number(Request::new(GetBlockNumberRequest {}))
            .await
            .unwrap();
        assert_eq!(number.into_inner().block_number, 0);

        for use_latest in [false, true] {
            let found = service
                .get_block_by_number(Request::new(GetBlockByNumberRequest {
                    block_number: 0,
                    use_latest,
                    include_transactions: true,
                }))
                .await
                .unwrap()
                .into_inner()
                .block
                .expect("block 0");
            assert_eq!(found.hash, block.hash.to_vec());
        }
        let by_hash = service
            .get_block_by_hash(Request::new(GetBlockByHashRequest {
                hash: block.hash.to_vec(),
                include_transactions: false,
            }))
            .await
            .unwrap()
            .into_inner()
            .block
            .expect("block by hash");
        assert_eq!(by_hash.block_number, 0);

        let balance = service
            .get_balance(Request::new(GetBalanceRequest {
                address: funded.0.to_vec(),
                block_number: 0,
                use_latest: true,
            }))
            .await
            .unwrap()
            .into_inner()
            .balance;
        assert_eq!(balance.len(), 32);
        assert_eq!(
            u128::from_be_bytes(balance[16..].try_into().unwrap()),
            5_000
        );
        assert!(balance[..16].iter().all(|b| *b == 0));

        let count = service
            .get_transaction_count(Request::new(GetTransactionCountRequest {
                address: funded.0.to_vec(),
                block_number: 0,
                use_latest: true,
            }))
            .await
            .unwrap();
        assert_eq!(count.into_inner().count, 0);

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

        // Without EVM: no code, and a zero storage word.
        let code = service
            .get_code(Request::new(GetCodeRequest {
                address: funded.0.to_vec(),
                block_number: 0,
                use_latest: true,
            }))
            .await
            .unwrap();
        assert!(code.into_inner().code.is_empty());
        let word = service
            .get_storage_at(Request::new(GetStorageAtRequest {
                address: funded.0.to_vec(),
                slot: vec![0u8; 32],
                block_number: 0,
                use_latest: true,
            }))
            .await
            .unwrap();
        assert_eq!(word.into_inner().value, vec![0u8; 32]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_missing_things_are_empty_answers() {
        let (service, _, _) = one_block_service().await;
        let unknown = vec![0xab; 32];

        let block = service
            .get_block_by_number(Request::new(GetBlockByNumberRequest {
                block_number: 99,
                use_latest: false,
                include_transactions: false,
            }))
            .await
            .unwrap();
        assert!(block.into_inner().block.is_none());
        let block = service
            .get_block_by_hash(Request::new(GetBlockByHashRequest {
                hash: unknown.clone(),
                include_transactions: false,
            }))
            .await
            .unwrap();
        assert!(block.into_inner().block.is_none());
        let tx = service
            .get_transaction_by_hash(Request::new(GetTransactionByHashRequest {
                hash: unknown.clone(),
            }))
            .await
            .unwrap();
        assert!(tx.into_inner().transaction.is_none());
        let receipt = service
            .get_transaction_receipt(Request::new(GetTransactionReceiptRequest { hash: unknown }))
            .await
            .unwrap();
        assert!(receipt.into_inner().receipt.is_none());
    }

    /// A transaction that applied is found by hash through the chain's index, with
    /// a receipt naming the block it applied in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_applied_transaction_and_receipt_are_found_by_hash() {
        let (service, genesis, _) = one_block_service().await;
        let account = crate::pqc::PqAccount::new_dilithium3();
        let fee = 21_000 * crate::mining::BASE_FEE_INITIAL;
        let tx = BlockchainTx::new(account.address(), [9u8; 20], 100, fee, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&account)
            .unwrap();
        let block = {
            let mut chain = service.blockchain.write().await;
            chain.set_balance(account.address(), 100 + fee).unwrap();
            let mut header = crate::blockchain::BlockHeader::new(
                vec![genesis.hash],
                1,
                crate::types::StreamType::StreamA,
                4,
                crate::mining::BASE_FEE_INITIAL,
            );
            header.cumulative_work = chain
                .expected_cumulative_work(&header.parent_hashes, header.stream_type, 4)
                .unwrap();
            let block = Block::new(header, vec![tx.clone()]);
            chain.add_block_unchecked(block.clone()).await.unwrap();
            block
        };

        let found = service
            .get_transaction_by_hash(Request::new(GetTransactionByHashRequest {
                hash: tx.hash.to_vec(),
            }))
            .await
            .unwrap()
            .into_inner()
            .transaction
            .expect("transaction");
        assert_eq!(found.hash, tx.hash.to_vec());
        assert_eq!(found.from, account.address().to_vec());
        assert_eq!(found.nonce, 0);

        let receipt = service
            .get_transaction_receipt(Request::new(GetTransactionReceiptRequest {
                hash: tx.hash.to_vec(),
            }))
            .await
            .unwrap()
            .into_inner()
            .receipt
            .expect("receipt");
        assert_eq!(receipt.transaction_hash, tx.hash.to_vec());
        assert_eq!(receipt.block_number, 1);
        assert_eq!(receipt.block_hash, block.hash.to_vec());
        assert_eq!(receipt.transaction_index, 0);
        assert_eq!(receipt.gas_used, tx.gas_limit);
    }

    /// Block and receipt gas come from the stored receipts, the receipt carries the
    /// logs, and the block gives its state root and the chain's block gas limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_gas_logs_and_state_root_come_from_the_chain() {
        use crate::storage::{key_prefix, make_key};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
        let mut chain = Blockchain::with_storage(db.clone()).unwrap();
        let genesis = Block::new(
            crate::blockchain::BlockHeader::new(
                vec![],
                0,
                crate::types::StreamType::StreamA,
                4,
                crate::mining::BASE_FEE_INITIAL,
            ),
            vec![],
        );
        chain.add_block_unchecked(genesis.clone()).await.unwrap();
        let (alice, bob) = (
            crate::pqc::PqAccount::new_dilithium3(),
            crate::pqc::PqAccount::new_dilithium3(),
        );
        let fee = 100_000 * crate::mining::BASE_FEE_INITIAL;
        let signed = |account: &crate::pqc::PqAccount| {
            BlockchainTx::new(account.address(), [9u8; 20], 1, fee, 0)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign_pq(account)
                .unwrap()
        };
        let (first, second) = (signed(&alice), signed(&bob));
        chain.set_balance(alice.address(), 1 + fee).unwrap();
        chain.set_balance(bob.address(), 1 + fee).unwrap();
        let mut header = crate::blockchain::BlockHeader::new(
            vec![genesis.hash],
            1,
            crate::types::StreamType::StreamA,
            4,
            crate::mining::BASE_FEE_INITIAL,
        );
        header.state_root = Hash([0x5a; 32]);
        header.cumulative_work = chain
            .expected_cumulative_work(&header.parent_hashes, header.stream_type, 4)
            .unwrap();
        let block = Block::new(header, vec![first.clone(), second.clone()]);
        chain.add_block_unchecked(block.clone()).await.unwrap();

        // Receipts with known figures, the second with one log.
        let log = crate::evm::EvmLog {
            address: Address([7u8; 20]),
            topics: vec![[1u8; 32], [2u8; 32]],
            data: vec![0xde, 0xad],
        };
        for (tx, gas_used, logs) in [(&first, 30_000, vec![]), (&second, 45_000, vec![log])] {
            let receipt = crate::blockchain::TxReceipt {
                success: true,
                gas_used,
                effective_gas_price: crate::mining::BASE_FEE_INITIAL,
                logs,
                contract_address: None,
            };
            db.insert_raw(
                make_key(key_prefix::RECEIPT, &tx.hash.0),
                bincode::serialize(&receipt).unwrap(),
            )
            .unwrap();
        }
        let service = BlockchainServiceV2Impl::new(Arc::new(RwLock::new(chain)));

        let got = service
            .get_block_by_hash(Request::new(GetBlockByHashRequest {
                hash: block.hash.to_vec(),
                include_transactions: false,
            }))
            .await
            .unwrap()
            .into_inner()
            .block
            .expect("block");
        assert_eq!(got.gas_used, 75_000);
        assert_eq!(got.gas_limit, crate::blockchain::MAX_BLOCK_GAS);
        assert_eq!(got.state_root, vec![0x5a; 32]);

        let receipt = service
            .get_transaction_receipt(Request::new(GetTransactionReceiptRequest {
                hash: second.hash.to_vec(),
            }))
            .await
            .unwrap()
            .into_inner()
            .receipt
            .expect("receipt");
        assert_eq!(receipt.gas_used, 45_000);
        assert_eq!(receipt.cumulative_gas_used, 75_000);
        assert_eq!(receipt.logs.len(), 1);
        let got_log = &receipt.logs[0];
        assert_eq!(got_log.address, vec![7u8; 20]);
        assert_eq!(got_log.topics, vec![vec![1u8; 32], vec![2u8; 32]]);
        assert_eq!(got_log.data, vec![0xde, 0xad]);
        assert_eq!(got_log.transaction_index, 1);
        assert_eq!(got_log.log_index, 0);
        assert_eq!(got_log.block_hash, block.hash.to_vec());
    }

    /// Addresses must be 20 bytes and hashes 32: anything else is InvalidArgument.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_wrong_length_addresses_and_hashes_are_refused() {
        let (service, _, _) = one_block_service().await;

        for len in [0usize, 19, 21, 32] {
            let refused = service
                .get_balance(Request::new(GetBalanceRequest {
                    address: vec![1; len],
                    block_number: 0,
                    use_latest: true,
                }))
                .await
                .unwrap_err();
            assert_eq!(
                refused.code(),
                tonic::Code::InvalidArgument,
                "address of {len}"
            );
            let refused = service
                .get_code(Request::new(GetCodeRequest {
                    address: vec![1; len],
                    block_number: 0,
                    use_latest: true,
                }))
                .await
                .unwrap_err();
            assert_eq!(
                refused.code(),
                tonic::Code::InvalidArgument,
                "address of {len}"
            );
        }
        for len in [0usize, 20, 31, 33] {
            let hash = vec![1; len];
            let codes = [
                service
                    .get_block_by_hash(Request::new(GetBlockByHashRequest {
                        hash: hash.clone(),
                        include_transactions: false,
                    }))
                    .await
                    .map(|_| ())
                    .unwrap_err()
                    .code(),
                service
                    .get_transaction_by_hash(Request::new(GetTransactionByHashRequest {
                        hash: hash.clone(),
                    }))
                    .await
                    .map(|_| ())
                    .unwrap_err()
                    .code(),
                service
                    .get_transaction_receipt(Request::new(GetTransactionReceiptRequest {
                        hash: hash.clone(),
                    }))
                    .await
                    .map(|_| ())
                    .unwrap_err()
                    .code(),
                service
                    .get_storage_at(Request::new(GetStorageAtRequest {
                        address: vec![1; 20],
                        slot: hash,
                        block_number: 0,
                        use_latest: true,
                    }))
                    .await
                    .map(|_| ())
                    .unwrap_err()
                    .code(),
            ];
            assert!(
                codes.iter().all(|c| *c == tonic::Code::InvalidArgument),
                "hash of {len}: {codes:?}"
            );
        }
    }

    /// Amounts arrive in the 32-byte form `u128_to_bytes` writes; shorter is fine,
    /// and only an amount past `u128` is refused.
    #[test]
    fn amounts_read_back_what_they_write() {
        for v in [0u128, 1, 1_000_000_007, u128::MAX] {
            let bytes = BlockchainServiceV2Impl::u128_to_bytes(v);
            assert_eq!(bytes.len(), 32);
            assert_eq!(BlockchainServiceV2Impl::bytes_to_u128(&bytes), Some(v));
        }
        assert_eq!(BlockchainServiceV2Impl::bytes_to_u128(&[]), Some(0));
        assert_eq!(BlockchainServiceV2Impl::bytes_to_u128(&[1, 0]), Some(256));
        let mut too_big = vec![0u8; 32];
        too_big[15] = 1;
        assert_eq!(BlockchainServiceV2Impl::bytes_to_u128(&too_big), None);
        // Zero padding past 32 bytes is not the documented form either.
        let mut too_long = vec![0u8; 33];
        too_long[32] = 1;
        assert_eq!(BlockchainServiceV2Impl::bytes_to_u128(&too_long), None);
    }

    /// A transfer is 21,000; a deployment, or a call this node cannot simulate,
    /// gets the byte-count guess.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gas_estimates_without_a_simulation() {
        let (service, _, funded) = one_block_service().await;
        let estimate = |to: Vec<u8>, data: Vec<u8>| {
            service.estimate_gas(Request::new(EstimateGasRequest {
                call: Some(TransactionCall {
                    from: funded.0.to_vec(),
                    to,
                    value: BlockchainServiceV2Impl::u128_to_bytes(5),
                    data,
                    gas_price: 0,
                    gas_limit: 0,
                }),
            }))
        };
        let gas =
            |r: Result<Response<EstimateGasResponse>, Status>| r.unwrap().into_inner().gas_estimate;
        let s = crate::blockchain::estimate_signature_surcharge();
        assert_eq!(gas(estimate(vec![0x44; 20], vec![]).await), 21_000 + s);
        assert_eq!(
            gas(estimate(vec![], vec![1; 10]).await),
            21_000 + 160 + 32_000 + s
        );
        assert_eq!(
            gas(estimate(vec![0x44; 20], vec![1; 4]).await),
            21_000 + 64 + s
        );
    }

    /// A call that leaves its gas limit out may use a block's worth, as in `eth_call`.
    #[tokio::test]
    async fn a_call_without_gas_may_use_a_blocks_worth() {
        let mut chain = Blockchain::new();
        let executor = crate::evm::EvmTransactionExecutor::new();
        // GAS, then return it as a 32-byte word.
        let code = hex::decode("5a60005260206000f3").unwrap();
        executor.state().store_contract(Address([7u8; 20]), code);
        chain.evm_enabled = true;
        chain.evm_executor = Some(executor);
        let service = BlockchainServiceV2Impl::new(Arc::new(RwLock::new(chain)));
        let call = TransactionCall {
            to: vec![7u8; 20],
            data: vec![1],
            ..Default::default()
        };
        let tx = BlockchainServiceV2Impl::call_transaction(&call).unwrap();
        let Ok(Ok(ran)) = service.simulate(&tx).await else {
            panic!("the call failed");
        };
        let left = BlockchainServiceV2Impl::bytes_to_u128(&ran.output).unwrap();
        let cap = u128::from(crate::blockchain::MAX_BLOCK_GAS);
        assert!(left > cap - 100_000, "{left}");
    }

    /// The estimate covers gas that is refunded only when the call ends, as
    /// `eth_estimateGas` does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_gas_estimate_covers_the_gas_later_refunded() {
        let mut chain = Blockchain::new();
        let executor = crate::evm::EvmTransactionExecutor::new();
        // SSTORE 1 at slot 0, SSTORE 0 at slot 0.
        executor.state().store_contract(
            Address([7u8; 20]),
            hex::decode("60016000556000600055").unwrap(),
        );
        chain.evm_enabled = true;
        chain.evm_executor = Some(executor);
        let service = BlockchainServiceV2Impl::new(Arc::new(RwLock::new(chain)));
        let call = TransactionCall {
            from: vec![0x33; 20],
            to: vec![7u8; 20],
            value: vec![],
            data: vec![1],
            gas_price: 0,
            gas_limit: 0,
        };
        let request = EstimateGasRequest {
            call: Some(call.clone()),
        };
        let estimate = service.estimate_gas(Request::new(request)).await.unwrap();
        let mut tx = BlockchainServiceV2Impl::call_transaction(&call).unwrap();
        // A block gives the EVM what the signature check leaves.
        tx.gas_limit =
            estimate.into_inner().gas_estimate - crate::blockchain::estimate_signature_surcharge();
        let ran = service.simulate(&tx).await;
        assert!(matches!(ran, Ok(Ok(_))), "{} gas: {ran:?}", tx.gas_limit);
    }

    /// Empty, non-JSON, unsigned and Ed25519-signed transactions are refused:
    /// consensus takes only post-quantum signatures, and the pool checks them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_bad_raw_transactions_are_refused() {
        let (service, _, _) = one_block_service().await;
        // Funded for a fee the pool takes, so only the signature is wrong.
        let sender = Address([0x55; 20]);
        let fee = 21_000 * crate::blockchain::MIN_BASE_FEE_PER_GAS;
        service
            .blockchain
            .write()
            .await
            .set_balance(sender, 10 * fee)
            .unwrap();
        let transfer = || {
            BlockchainTx::new(sender, Address([0x44; 20]), 1, fee, 0)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
        };
        let unsigned = serde_json::to_vec(&transfer()).unwrap();
        let classical = serde_json::to_vec(&transfer().sign(&[7u8; 32])).unwrap();

        for (raw, by_signature) in [
            (Vec::new(), false),
            (b"not json".to_vec(), false),
            (b"{}".to_vec(), false),
            (unsigned, true),
            (classical, true),
        ] {
            let refused = service
                .send_raw_transaction(Request::new(SendRawTransactionRequest {
                    raw_transaction: raw.clone(),
                }))
                .await
                .unwrap_err();
            assert_eq!(
                refused.code(),
                tonic::Code::InvalidArgument,
                "{:?}: {refused:?}",
                String::from_utf8_lossy(&raw)
            );
            if by_signature {
                assert!(
                    refused.message().to_lowercase().contains("signature"),
                    "{refused:?}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_blocks_batch_is_capped_and_cannot_overflow() {
        let (service, block, _) = one_block_service().await;
        let batch = |start_block: u64, count: u32| GetBlocksBatchRequest {
            start_block,
            count,
            include_transactions: false,
        };

        let blocks = service
            .get_blocks_batch(Request::new(batch(0, 5)))
            .await
            .unwrap()
            .into_inner()
            .blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].hash, block.hash.to_vec());

        let blocks = service
            .get_blocks_batch(Request::new(batch(0, u32::MAX)))
            .await
            .unwrap()
            .into_inner()
            .blocks;
        assert_eq!(blocks.len(), 1);

        // Used to overflow `start_block + count` and panic.
        for start in [u64::MAX, u64::MAX - 1, u64::MAX - 99] {
            let blocks = service
                .get_blocks_batch(Request::new(batch(start, 100)))
                .await
                .unwrap()
                .into_inner()
                .blocks;
            assert!(blocks.is_empty());
        }
    }

    #[tokio::test]
    async fn test_estimate_gas_and_gas_price() {
        let service = BlockchainServiceV2Impl::new(Arc::new(RwLock::new(Blockchain::new())));
        let estimate = |to: Vec<u8>, data: Vec<u8>| EstimateGasRequest {
            call: Some(TransactionCall {
                from: vec![],
                to,
                value: vec![],
                data,
                gas_price: 0,
                gas_limit: 0,
            }),
        };
        let transfer = service
            .estimate_gas(Request::new(estimate(vec![1; 20], vec![])))
            .await
            .unwrap();
        let s = crate::blockchain::estimate_signature_surcharge();
        assert_eq!(transfer.into_inner().gas_estimate, 21_000 + s);
        let create = service
            .estimate_gas(Request::new(estimate(vec![], vec![0; 10])))
            .await
            .unwrap();
        assert_eq!(create.into_inner().gas_estimate, 21_000 + 160 + 32_000 + s);
        let price = service
            .get_gas_price(Request::new(GetGasPriceRequest {}))
            .await
            .unwrap();
        // As eth_gasPrice: the base fee with a 0.1 gwei tip.
        assert_eq!(
            u128::from(price.into_inner().gas_price),
            crate::mining::BASE_FEE_INITIAL + 100_000_000
        );
    }
}
