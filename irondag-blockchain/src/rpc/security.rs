//! Risk, forensics, fairness, MEV and security-policy methods.

use super::*;

impl RpcServer {
    /// irondag_getRiskScore - Get risk score for an address
    pub(super) async fn irondag_get_risk_score(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let scorer = self.security_scorer.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Security scoring not enabled".to_string(),
            data: None,
        })?;

        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let address_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid address parameter".to_string(),
                data: None,
            })?;

        let address = parse_address(address_str)?;

        let scorer_guard = scorer.read().await;
        let risk_score = scorer_guard.score_address(&address);

        Ok(serde_json::json!({
            "score": risk_score.score,
            "confidence": risk_score.confidence,
            "labels": risk_score.labels,
        }))
    }

    /// irondag_getRiskLabels - Get risk labels for an address
    pub(super) async fn irondag_get_risk_labels(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let scorer = self.security_scorer.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Security scoring not enabled".to_string(),
            data: None,
        })?;

        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let address_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid address parameter".to_string(),
                data: None,
            })?;

        let address = parse_address(address_str)?;

        let scorer_guard = scorer.read().await;
        let risk_score = scorer_guard.score_address(&address);

        Ok(serde_json::json!({
            "labels": risk_score.labels,
        }))
    }

    /// irondag_getTransactionRisk - Get risk score for a transaction
    pub(super) async fn irondag_get_transaction_risk(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let scorer = self.security_scorer.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Security scoring not enabled".to_string(),
            data: None,
        })?;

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
                message: "Invalid transaction hash parameter".to_string(),
                data: None,
            })?;

        let tx_hash = parse_hash(hash_str)?;

        // Find transaction in blockchain
        let blockchain = self.acquire_blockchain_read().await?;
        let found_tx = blockchain
            .get_transaction_by_hash(&tx_hash)
            .map(|(_, tx, _)| tx);
        drop(blockchain);

        let tx = found_tx.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Transaction not found".to_string(),
            data: None,
        })?;

        let scorer_guard = scorer.read().await;
        let risk_score = scorer_guard.score_transaction(&tx);

        Ok(serde_json::json!({
            "score": risk_score.score,
            "confidence": risk_score.confidence,
            "labels": risk_score.labels,
        }))
    }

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

    /// irondag_traceFunds - Trace funds from a source address
    pub(super) async fn irondag_trace_funds(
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
        let source = parse_address(address_str)?;

        let max_hops = params_array
            .get(1)
            .and_then(|v| v.as_u64())
            .unwrap_or(5)
            .min(10) as usize;

        let max_paths = params_array
            .get(2)
            .and_then(|v| v.as_u64())
            .unwrap_or(10)
            .min(100) as usize;

        if let Some(forensic) = &self.forensic_analyzer {
            let analyzer = forensic.read().await;
            let flows = analyzer.trace_funds(source, max_hops, max_paths);

            let flows_json: Vec<Value> = flows.iter().map(|flow| {
                serde_json::json!({
                    "path": flow.path.iter().map(|a| format!("0x{}", hex::encode(a))).collect::<Vec<_>>(),
                    "transactions": flow.transactions.iter().map(|h| format!("0x{}", hex::encode(h))).collect::<Vec<_>>(),
                    "total_value": format!("0x{:x}", flow.total_value),
                    "hop_count": flow.hop_count,
                })
            }).collect();

            Ok(serde_json::json!({
                "source": format!("0x{}", hex::encode(source)),
                "max_hops": max_hops,
                "flows_found": flows.len(),
                "flows": flows_json,
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Forensic analyzer not available".to_string(),
                data: None,
            })
        }
    }

    /// irondag_getAddressSummary - Get comprehensive address summary
    pub(super) async fn irondag_get_address_summary(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let address_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid address parameter".to_string(),
                data: None,
            })?;

        let address = parse_address(address_str)?;

        if let Some(forensic) = &self.forensic_analyzer {
            let analyzer = forensic.read().await;
            let summary = analyzer.generate_address_summary(address);

            Ok(serde_json::json!({
                "address": format!("0x{}", hex::encode(address)),
                "total_received": format!("0x{:x}", summary.total_received),
                "total_sent": format!("0x{:x}", summary.total_sent),
                "net_balance": format!("0x{:x}", u128::try_from(summary.net_balance.max(0)).unwrap_or(0)),
                "incoming_tx_count": summary.incoming_tx_count,
                "outgoing_tx_count": summary.outgoing_tx_count,
                "unique_contacts": summary.unique_contacts,
                "first_seen": summary.first_seen,
                "last_seen": summary.last_seen,
                "suspicious_patterns": summary.suspicious_patterns,
                "risk_indicators": summary.risk_indicators,
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Forensic analyzer not available".to_string(),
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
        let mut transactions = Vec::new();

        // Iterate through last 1000 blocks in reverse to get most recent first
        let mut blocks = blockchain.get_blocks_tail(1000);
        drop(blockchain);
        blocks.reverse();

        for block in blocks {
            for tx in &block.transactions {
                // Check if address is involved (sender or receiver)
                if tx.from == address || tx.to == address {
                    transactions.push(serde_json::json!({
                        "hash": format!("0x{}", hex::encode(tx.hash)),
                        "from": format!("0x{}", hex::encode(tx.from)),
                        "to": format!("0x{}", hex::encode(tx.to)),
                        "value": format!("0x{:x}", tx.value),
                        "fee": format!("0x{:x}", tx.fee),
                        "nonce": format!("0x{:x}", tx.nonce),
                        "block_number": format!("0x{:x}", block.header.block_number),
                        "block_hash": format!("0x{}", hex::encode(block.hash)),
                        "timestamp": format!("0x{:x}", block.header.timestamp),
                        "direction": if tx.from == address { "outgoing" } else { "incoming" },
                    }));

                    if transactions.len() >= limit {
                        break;
                    }
                }
            }
            if transactions.len() >= limit {
                break;
            }
        }

        Ok(serde_json::json!({
            "address": format!("0x{}", hex::encode(address)),
            "total": transactions.len(),
            "limit": limit,
            "transactions": transactions,
        }))
    }

    /// irondag_detectAnomalies - Detect anomalies for an address
    pub(super) async fn irondag_detect_anomalies(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let address_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid address parameter".to_string(),
                data: None,
            })?;

        let address = parse_address(address_str)?;

        if let Some(forensic) = &self.forensic_analyzer {
            let analyzer = forensic.read().await;
            let detection = analyzer.detect_anomalies(address);

            let anomalies_json: Vec<Value> = detection.anomalies.iter().map(|anomaly| {
                serde_json::json!({
                    "type": format!("{:?}", anomaly.anomaly_type),
                    "description": anomaly.description,
                    "severity": anomaly.severity,
                    "related_addresses": anomaly.related_addresses.iter().map(|a| format!("0x{}", hex::encode(a))).collect::<Vec<_>>(),
                })
            }).collect();

            Ok(serde_json::json!({
                "address": format!("0x{}", hex::encode(address)),
                "anomaly_score": detection.anomaly_score,
                "confidence": detection.confidence,
                "anomalies": anomalies_json,
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Forensic analyzer not available".to_string(),
                data: None,
            })
        }
    }

    /// irondag_findRelatedAddresses - Find addresses that interacted with the target
    pub(super) async fn irondag_find_related_addresses(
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

        let max_results = params_array.get(1).and_then(|v| v.as_u64()).unwrap_or(50) as usize;

        if let Some(forensic) = &self.forensic_analyzer {
            let analyzer = forensic.read().await;
            let related = analyzer.find_related_addresses(address, max_results);

            Ok(serde_json::json!({
                "address": format!("0x{}", hex::encode(address)),
                "related_count": related.len(),
                "related_addresses": related.iter().map(|a| format!("0x{}", hex::encode(a))).collect::<Vec<_>>(),
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Forensic analyzer not available".to_string(),
                data: None,
            })
        }
    }

    /// irondag_addSecurityPolicy - Add a new security policy
    pub(super) async fn irondag_add_security_policy(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let policy_manager = self.policy_manager.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Policy manager not available".to_string(),
            data: None,
        })?;

        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        // Parse policy from JSON
        let policy_json = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid policy parameter".to_string(),
                data: None,
            })?;

        let policy: crate::security::SecurityPolicy = serde_json::from_value(policy_json.clone())
            .map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("Invalid policy format: {}", e),
            data: None,
        })?;

        let mut manager = policy_manager.write().await;
        match manager.add_policy(policy.clone()) {
            Ok(policy_id) => Ok(serde_json::json!({
                "policy_id": policy_id,
                "message": "Policy added successfully",
                "policy": serde_json::to_value(&policy).unwrap_or(Value::Null),
            })),
            Err(e) => Err(JsonRpcError {
                code: -32603,
                message: format!("Failed to add policy: {}", e),
                data: None,
            }),
        }
    }

    /// irondag_removeSecurityPolicy - Remove a security policy
    pub(super) async fn irondag_remove_security_policy(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let policy_manager = self.policy_manager.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Policy manager not available".to_string(),
            data: None,
        })?;

        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let owner_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid owner address parameter".to_string(),
                data: None,
            })?;
        let owner = parse_address(owner_str)?;

        let policy_id = params
            .as_array()
            .and_then(|arr| arr.get(1))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid policy_id parameter".to_string(),
                data: None,
            })?;

        let mut manager = policy_manager.write().await;
        match manager.remove_policy(owner, policy_id) {
            Ok(_) => Ok(serde_json::json!({
                "message": "Policy removed successfully"
            })),
            Err(e) => Err(JsonRpcError {
                code: -32603,
                message: format!("Failed to remove policy: {}", e),
                data: None,
            }),
        }
    }

    /// irondag_getSecurityPolicies - Get all security policies for an owner
    pub(super) async fn irondag_get_security_policies(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let policy_manager = self.policy_manager.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Policy manager not available".to_string(),
            data: None,
        })?;

        let owner = if let Some(p) = params {
            if let Some(arr) = p.as_array() {
                if let Some(v) = arr.get(0) {
                    if let Some(s) = v.as_str() {
                        parse_address(s).map_err(|e| JsonRpcError {
                            code: -32602,
                            message: format!("Invalid owner address: {}", e.message),
                            data: None,
                        })?
                    } else {
                        Address::zero()
                    }
                } else {
                    Address::zero()
                }
            } else {
                Address::zero()
            }
        } else {
            Address::zero()
        };

        let manager = policy_manager.read().await;
        let policies = manager.get_policies(owner);

        Ok(serde_json::json!({
            "owner": format!("0x{}", hex::encode(owner)),
            "policy_count": policies.len(),
            "policies": policies.iter().map(|p| serde_json::to_value(p).unwrap_or(Value::Null)).collect::<Vec<_>>(),
        }))
    }

    /// irondag_setPolicyEnabled - Enable or disable a policy
    pub(super) async fn irondag_set_policy_enabled(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let policy_manager = self.policy_manager.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Policy manager not available".to_string(),
            data: None,
        })?;

        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let owner_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid owner address parameter".to_string(),
                data: None,
            })?;
        let owner = parse_address(owner_str)?;

        let policy_id = params
            .as_array()
            .and_then(|arr| arr.get(1))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid policy_id parameter".to_string(),
                data: None,
            })?;

        let enabled = params
            .as_array()
            .and_then(|arr| arr.get(2))
            .and_then(|v| v.as_bool())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid enabled parameter".to_string(),
                data: None,
            })?;

        let mut manager = policy_manager.write().await;
        match manager.set_policy_enabled(owner, policy_id, enabled) {
            Ok(_) => Ok(serde_json::json!({
                "message": format!("Policy {} {}", policy_id, if enabled { "enabled" } else { "disabled" })
            })),
            Err(e) => Err(JsonRpcError {
                code: -32603,
                message: format!("Failed to update policy: {}", e),
                data: None,
            }),
        }
    }

    /// irondag_evaluateTransactionPolicy - Evaluate a transaction against policies
    pub(super) async fn irondag_evaluate_transaction_policy(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let policy_manager = self.policy_manager.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Policy manager not available".to_string(),
            data: None,
        })?;

        let security_scorer = self.security_scorer.as_ref().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "Security scorer not available".to_string(),
            data: None,
        })?;

        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        // Parse transaction hash
        let tx_hash_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid transaction hash parameter".to_string(),
                data: None,
            })?;
        let tx_hash = parse_hash(tx_hash_str)?;

        // Get owner address (optional)
        let owner_str = params
            .as_array()
            .and_then(|arr| arr.get(1))
            .and_then(|v| v.as_str())
            .map(|s| parse_address(s))
            .transpose()
            .map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid owner address: {}", e.message),
                data: None,
            })?;
        let owner = owner_str.unwrap_or(Address::zero());

        // Find transaction
        let blockchain = self.acquire_blockchain_read().await?;
        let tx = blockchain
            .get_transaction_by_hash(&tx_hash)
            .map(|(_, t, _)| t);
        drop(blockchain);

        let tx = tx.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Transaction not found".to_string(),
            data: None,
        })?;

        // Get risk score
        let scorer = security_scorer.read().await;
        let risk_score = scorer.score_transaction(&tx);
        drop(scorer);

        // Evaluate policies
        let manager = policy_manager.read().await;
        let evaluation = manager.evaluate_transaction(&tx, &risk_score, owner);

        Ok(serde_json::json!({
            "triggered": evaluation.triggered,
            "message": evaluation.message,
            "action": evaluation.action.map(|a| serde_json::to_value(&a).unwrap_or(Value::Null)),
            "policy": evaluation.policy.map(|p| serde_json::to_value(&p).unwrap_or(Value::Null)),
            "risk_score": {
                "score": risk_score.score,
                "confidence": risk_score.confidence,
                "labels": risk_score.labels,
            }
        }))
    }
}
