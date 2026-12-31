//! Transaction ordering, fairness, MEV and address history methods.

use super::*;

impl RpcServer {
    /// irondag_getFairnessMetrics - Get fairness metrics for a block
    pub(super) async fn irondag_get_fairness_metrics(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let hash_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid block hash parameter".to_string(),
                data: None,
            })?;

        let block_hash = parse_hash(hash_str)?;

        // Find block in blockchain
        let blockchain = self.acquire_blockchain_read().await?;
        let block = blockchain.get_block_by_hash(&block_hash);
        let block = block.as_ref().cloned();
        drop(blockchain);

        if let Some(block) = block {
            // Get fairness metrics from mining manager if available
            if let Some(mining_mgr) = &self.mining_manager {
                let metrics = mining_mgr.get_fairness_metrics(&block).await;
                Ok(serde_json::json!({
                    "reordering_distance": metrics.reordering_distance,
                    "sandwich_detections": metrics.sandwich_detections,
                    "backrun_detections": metrics.backrun_detections,
                    "frontrun_detections": metrics.frontrun_detections,
                    "estimated_mev_value": format!("0x{:x}", metrics.estimated_mev_value),
                    "fairness_score": metrics.fairness_score,
                    "transaction_count": metrics.transaction_count,
                    "avg_transaction_age": metrics.avg_transaction_age,
                    "fee_concentration": metrics.fee_concentration,
                }))
            } else {
                // Return basic metrics if mining manager not available
                Ok(serde_json::json!({
                    "reordering_distance": 0.0,
                    "sandwich_detections": 0,
                    "backrun_detections": 0,
                    "frontrun_detections": 0,
                    "estimated_mev_value": "0x0",
                    "fairness_score": 1.0,
                    "transaction_count": block.transactions.len(),
                    "avg_transaction_age": 0.0,
                    "fee_concentration": 0.0,
                }))
            }
        } else {
            Err(JsonRpcError {
                code: -32602,
                message: "Block not found".to_string(),
                data: None,
            })
        }
    }

    /// irondag_getOrderingPolicy - Get current transaction ordering policy
    pub(super) async fn irondag_get_ordering_policy(&self) -> Result<Value, JsonRpcError> {
        if let Some(mining_mgr) = &self.mining_manager {
            let policy = mining_mgr.get_ordering_policy().await;
            Ok(serde_json::json!({
                "policy": policy.name(),
                "description": match policy {
                    crate::mining::ordering::OrderingPolicy::Fifo => "First-In-First-Out (most fair)",
                    crate::mining::ordering::OrderingPolicy::Random => "Random ordering (prevents front-running)",
                    crate::mining::ordering::OrderingPolicy::FeeBased => "Fee-based ordering (maximizes miner revenue)",
                    crate::mining::ordering::OrderingPolicy::Hybrid => "Hybrid: FIFO with fee boost",
                    crate::mining::ordering::OrderingPolicy::TimeWeighted => "Time-weighted fairness",
                }
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Mining manager not available".to_string(),
                data: None,
            })
        }
    }

    /// irondag_setOrderingPolicy - Set transaction ordering policy
    pub(super) async fn irondag_set_ordering_policy(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let policy_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid policy parameter".to_string(),
                data: None,
            })?;

        let policy = match policy_str.to_lowercase().as_str() {
            "fifo" => crate::mining::ordering::OrderingPolicy::Fifo,
            "random" => crate::mining::ordering::OrderingPolicy::Random,
            "feebased" | "fee-based" => crate::mining::ordering::OrderingPolicy::FeeBased,
            "hybrid" => crate::mining::ordering::OrderingPolicy::Hybrid,
            "timeweighted" | "time-weighted" => {
                crate::mining::ordering::OrderingPolicy::TimeWeighted
            }
            _ => {
                return Err(JsonRpcError {
                    code: -32602,
                    message: format!("Unknown policy: {}. Valid options: fifo, random, feebased, hybrid, timeweighted", policy_str),
                    data: None,
                });
            }
        };

        if let Some(mining_mgr) = &self.mining_manager {
            mining_mgr.set_ordering_policy(policy).await;
            Ok(serde_json::json!({
                "success": true,
                "policy": policy.name(),
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Mining manager not available".to_string(),
                data: None,
            })
        }
    }

    /// irondag_getMevMetrics - Get MEV metrics for recent blocks
    pub(super) async fn irondag_get_mev_metrics(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let block_count = if let Some(params) = params {
            params
                .as_array()
                .and_then(|arr| arr.get(0))
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .min(MAX_MEV_BLOCKS) as usize
        } else {
            10
        };

        let recent_blocks: Vec<Block> = {
            let blockchain = self.acquire_blockchain_read().await?;
            let mut tail = blockchain.get_blocks_tail(block_count);
            tail.reverse();
            tail
        };

        if let Some(mining_mgr) = &self.mining_manager {
            let mut total_sandwich = 0u64;
            let mut total_backrun = 0u64;
            let mut total_frontrun = 0u64;
            let mut total_mev_value = 0u128;
            let mut total_fairness = 0.0;
            let mut block_count_actual = 0;

            for block in recent_blocks {
                let metrics = mining_mgr.get_fairness_metrics(&block).await;
                total_sandwich += metrics.sandwich_detections;
                total_backrun += metrics.backrun_detections;
                total_frontrun += metrics.frontrun_detections;
                total_mev_value += metrics.estimated_mev_value;
                total_fairness += metrics.fairness_score;
                block_count_actual += 1;
            }

            let avg_fairness = if block_count_actual > 0 {
                total_fairness / block_count_actual as f64
            } else {
                0.0
            };

            Ok(serde_json::json!({
                "blocks_analyzed": block_count_actual,
                "total_sandwich_attacks": total_sandwich,
                "total_backrun_attacks": total_backrun,
                "total_frontrun_attacks": total_frontrun,
                "total_mev_value": format!("0x{:x}", total_mev_value),
                "average_fairness_score": avg_fairness,
                "mev_detected": total_sandwich > 0 || total_backrun > 0 || total_frontrun > 0,
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Mining manager not available".to_string(),
                data: None,
            })
        }
    }

    /// irondag_getBlockFairness - Get detailed fairness metrics for a specific block
    pub(super) async fn irondag_get_block_fairness(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let hash_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid block hash parameter".to_string(),
                data: None,
            })?;

        let block_hash = parse_hash(hash_str)?;

        let blockchain = self.acquire_blockchain_read().await?;
        let block = blockchain.get_block_by_hash(&block_hash);
        let block = block.as_ref().cloned();
        drop(blockchain);

        if let Some(block) = block {
            if let Some(mining_mgr) = &self.mining_manager {
                let metrics = mining_mgr.get_fairness_metrics(&block).await;
                Ok(serde_json::json!({
                    "block_hash": format!("0x{}", hex::encode(block_hash)),
                    "block_number": block.header.block_number,
                    "reordering_distance": metrics.reordering_distance,
                    "sandwich_detections": metrics.sandwich_detections,
                    "backrun_detections": metrics.backrun_detections,
                    "frontrun_detections": metrics.frontrun_detections,
                    "estimated_mev_value": format!("0x{:x}", metrics.estimated_mev_value),
                    "fairness_score": metrics.fairness_score,
                    "transaction_count": metrics.transaction_count,
                    "avg_transaction_age": metrics.avg_transaction_age,
                    "fee_concentration": metrics.fee_concentration,
                }))
            } else {
                Err(JsonRpcError {
                    code: -32603,
                    message: "Mining manager not available".to_string(),
                    data: None,
                })
            }
        } else {
            Err(JsonRpcError {
                code: -32602,
                message: "Block not found".to_string(),
                data: None,
            })
        }
    }

    /// irondag_getAddressTransactions - Get transaction history for an address
    pub(super) async fn irondag_get_address_transactions(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let params_array = params.as_array().ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params format".to_string(),
            data: None,
        })?;

        let address_str = params_array
            .get(0)
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid address parameter".to_string(),
                data: None,
            })?;

        let address = parse_address(address_str)?;

        // Optional limit parameter (default 50, at most MAX_ADDRESS_TRANSACTIONS)
        let limit = params_array
            .get(1)
            .and_then(|v| v.as_u64())
            .unwrap_or(50)
            .min(MAX_ADDRESS_TRANSACTIONS as u64) as usize;

        let blockchain = self.acquire_blockchain_read().await?;
        let history = blockchain.address_transactions(&address, limit);
        drop(blockchain);
        let transactions: Vec<Value> = history
            .iter()
            .map(|tx| {
                serde_json::json!({
                    "hash": format!("0x{}", hex::encode(tx.hash)),
                    "from": format!("0x{}", hex::encode(tx.from)),
                    "to": format!("0x{}", hex::encode(tx.to)),
                    "value": format!("0x{:x}", tx.value),
                    "fee": format!("0x{:x}", tx.fee),
                    "nonce": format!("0x{:x}", tx.nonce),
                    "block_number": format!("0x{:x}", tx.block_number),
                    "block_hash": format!("0x{}", hex::encode(tx.block_hash)),
                    "timestamp": format!("0x{:x}", tx.timestamp),
                    "status": if tx.success { "0x1" } else { "0x0" },
                    "direction": if tx.from == address { "outgoing" } else { "incoming" },
                })
            })
            .collect();

        Ok(serde_json::json!({
            "address": format!("0x{}", hex::encode(address)),
            "total": transactions.len(),
            "limit": limit,
            "transactions": transactions,
        }))
    }
}
