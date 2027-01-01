//! IronDAG chain, DAG, stream, mining and node status methods.

use super::*;

impl RpcServer {
    /// irondag_getNetworkHealth - what peers have done to this node since it
    /// started: refused blocks by reason, orphans, reorgs and banned peers (roadmap
    /// 4.3, the adversarial testnet). Public and read-only, with no addresses in it.
    pub(super) async fn irondag_get_network_health(&self) -> Result<Value, JsonRpcError> {
        let counters = crate::metrics::PEER_BLOCK_COUNTERS.snapshot();
        let (orphan_blocks, orphan_bytes, peers_connected, peers_banned) =
            match self.network_manager {
                Some(ref nm) => {
                    let (blocks, bytes) = nm.orphan_pool_size().await;
                    (blocks, bytes, nm.peer_count(), nm.banned_count().await)
                }
                None => (0, 0, 0, 0),
            };
        let (forks, (peers_not_ready, peers_on_newer_rules)) = match self.network_manager {
            Some(ref nm) => (nm.forks(), nm.peer_readiness().await),
            None => Default::default(),
        };
        let height = self
            .blockchain_cached_block_number
            .load(std::sync::atomic::Ordering::Relaxed);
        let forks: Vec<Value> = forks
            .heights()
            .into_iter()
            .filter_map(|(name, fork)| {
                fork.map(|fork| {
                    serde_json::json!({
                        "name": name,
                        "height": fork,
                        "active": height >= fork,
                        "blocks_remaining": fork.saturating_sub(height),
                    })
                })
            })
            .collect();
        Ok(serde_json::json!({
            "node_started_at": crate::metrics::node_started_at(),
            "blocks_refused": counters.blocks_refused,
            "orphans_stored": counters.orphans_stored,
            "orphans_evicted": counters.orphans_evicted,
            "orphan_pool_blocks": orphan_blocks,
            "orphan_pool_bytes": orphan_bytes,
            "reorgs": counters.reorgs,
            "reorg_blocks_undone": counters.reorg_blocks_undone,
            "reorg_depth_max": counters.reorg_depth_max,
            "peers_connected": peers_connected,
            "peers_banned": peers_banned,
            "forks": forks,
            "peers_not_ready": peers_not_ready,
            "peers_on_newer_rules": peers_on_newer_rules,
        }))
    }

    /// irondag_getDagStats - Get GhostDAG statistics (cached)
    pub(super) async fn irondag_get_dag_stats(&self) -> Result<Value, JsonRpcError> {
        let cache_key = "irondag_getDagStats".to_string();
        let now = Instant::now();
        let current_block = self
            .blockchain_cached_block_number
            .load(std::sync::atomic::Ordering::Relaxed);

        // Aggressive caching: return cached response if < 10 seconds old, even if block changed.
        // This prevents lock contention from completely blocking stats during mining.
        const AGGRESSIVE_CACHE_TTL_SECS: u64 = 10;
        {
            let cache = self.response_cache.read().await;
            if let Some((cached_value, cached_time, _cached_block)) = cache.get(&cache_key) {
                if now.duration_since(*cached_time).as_secs() < AGGRESSIVE_CACHE_TTL_SECS {
                    return Ok(cached_value.clone());
                }
            }
        }

        let blockchain = self.acquire_blockchain_read().await?;
        let stats = blockchain.get_dag_stats();
        let coins_issued = blockchain.coins_issued();
        drop(blockchain);

        let result = serde_json::json!({
            "total_blocks": stats.total_blocks,
            "blue_blocks": stats.blue_blocks,
            "red_blocks": stats.red_blocks,
            "total_transactions": stats.total_transactions,
            "total_size_bytes": stats.total_size_bytes,
            "avg_block_size": stats.avg_block_size,
            "avg_txs_per_block": stats.avg_txs_per_block,
            "coins_issued": format!("0x{:x}", coins_issued),
        });

        {
            let mut cache = self.response_cache.write().await;
            if cache.len() >= RESPONSE_CACHE_MAX_SIZE {
                if let Some(evict_key) = cache.keys().next().cloned() {
                    cache.remove(&evict_key);
                }
            }
            cache.insert(cache_key, (result.clone(), now, current_block));
        }

        Ok(result)
    }

    /// irondag_getBlueScore - Get blue score for a block
    pub(super) async fn irondag_get_blue_score(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;
        let params_arr = params.as_array().ok_or_else(missing_params_error)?;

        let hash = extract_hash_param(params_arr, 0)?;

        let blockchain = self.acquire_blockchain_read().await?;
        let blue_score = if let Some(dag) = blockchain.ghostdag() {
            dag.read().await.get_blue_score(&hash).unwrap_or(0)
        } else {
            0
        };

        Ok(Value::String(format!("0x{:x}", blue_score)))
    }

    /// irondag_getTps - Get transactions per second
    pub(super) async fn irondag_get_tps(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let duration_seconds = optional_number(&params, 0, "durationSeconds")?.unwrap_or(60);

        let blockchain = self.acquire_blockchain_read().await?;
        let tps = blockchain.get_tps(duration_seconds);

        Ok(Value::String(format!("{:.2}", tps)))
    }

    /// irondag_getBlocksByStream - Get blocks filtered by stream type
    /// Params: [stream_type: "A"|"B"|"C", count: number (max `MAX_STREAM_BLOCKS`)]
    pub(super) async fn irondag_get_blocks_by_stream(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let stream_filter = match optional_param(&params, 0)? {
            None => "A".to_string(),
            Some(stream) => stream
                .as_str()
                .ok_or_else(|| invalid_param_error("streamType"))?
                .to_uppercase(),
        };
        let count = optional_number(&params, 1, "count")?
            .unwrap_or(10)
            .min(MAX_STREAM_BLOCKS as u64) as usize;

        // Validate stream type
        if !["A", "B", "C"].contains(&stream_filter.as_str()) {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("Invalid stream type: {}. Must be A, B, or C", stream_filter),
                data: None,
            });
        }

        let stream = match stream_filter.as_str() {
            "A" => crate::types::StreamType::StreamA,
            "B" => crate::types::StreamType::StreamB,
            _ => crate::types::StreamType::StreamC,
        };
        let blockchain = self.acquire_blockchain_read().await?;
        let filtered: Vec<_> = blockchain
            .latest_stream_blocks(stream, count)
            .into_iter()
            .map(|b| {
                (
                    blockchain.block_gas_used(&b),
                    blockchain.block_logs(&b.hash),
                    b,
                )
            })
            .collect();
        drop(blockchain);

        let blocks_json: Vec<Value> = filtered
            .into_iter()
            .map(|(gas_used, logs, b)| block_to_json(&b, gas_used, &logs))
            .collect();

        Ok(Value::Array(blocks_json))
    }

    /// irondag_getStreamCounts - Get total block count for each stream type
    /// Returns JSON object like {"A": 2500, "B": 1200, "C": 0}
    pub(super) async fn irondag_get_stream_counts(&self) -> Result<Value, JsonRpcError> {
        let blockchain = self.acquire_blockchain_read().await?;
        let [count_a, count_b, count_c] = blockchain.stream_block_counts();
        drop(blockchain);

        // Build JSON result
        Ok(json!({
            "A": count_a,
            "B": count_b,
            "C": count_c
        }))
    }

    /// Start BraidCore mining via RPC, with the streams the node mined before (a
    /// single-stream node stays on Stream A). Does nothing while mining runs. Refused on
    /// a node without a miner address: its blocks would pay no one.
    pub(super) async fn irondag_start_mining(
        &self,
        _params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        if let Some(mining_mgr) = &self.mining_manager {
            if self.miner_address == crate::mining::PLACEHOLDER_MINER
                && !*mining_mgr.is_mining().read().await
            {
                return Err(JsonRpcError {
                    code: -32000,
                    message: "This node has no miner address, so its block rewards would go to \
                              an address no one controls. Restart it with --miner-address set \
                              to your wallet's address."
                        .to_string(),
                    data: None,
                });
            }
            let status = if mining_mgr.resume_mining().await {
                "started"
            } else {
                "already_running"
            };
            Ok(json!({
                "status": status,
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Mining manager not available".to_string(),
                data: None,
            })
        }
    }

    /// Stop BraidCore mining via RPC
    pub(super) async fn irondag_stop_mining(
        &self,
        _params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        if let Some(mining_mgr) = &self.mining_manager {
            mining_mgr.stop_mining().await;
            Ok(json!({
                "status": "stopped",
            }))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "Mining manager not available".to_string(),
                data: None,
            })
        }
    }

    /// Get mining status and basic BraidCore configuration
    pub(super) async fn irondag_get_mining_status(&self) -> Result<Value, JsonRpcError> {
        if let Some(mining_mgr) = &self.mining_manager {
            let is_mining = *mining_mgr.is_mining().read().await;
            let pending_txs = mining_mgr.pending_count().await;

            // Use constants from mining module for stream configuration
            let stream_a_block_time_ms = crate::mining::STREAM_A_BLOCK_TIME.as_millis();
            let stream_b_block_time_ms = crate::mining::STREAM_B_BLOCK_TIME.as_millis();
            let stream_c_block_time_ms = crate::mining::STREAM_C_BLOCK_TIME.as_millis();

            Ok(json!({
                "is_mining": is_mining,
                "pending_txs": pending_txs,
                "streams": {
                    "streamA": {
                        "block_time_ms": stream_a_block_time_ms,
                        "max_txs": crate::mining::STREAM_A_MAX_TXS,
                        "reward": format!("0x{:x}", crate::mining::STREAM_A_REWARD),
                    },
                    "streamB": {
                        "block_time_ms": stream_b_block_time_ms,
                        "max_txs": crate::mining::STREAM_B_MAX_TXS,
                        "reward": format!("0x{:x}", crate::mining::STREAM_B_REWARD),
                    },
                    "streamC": {
                        "block_time_ms": stream_c_block_time_ms,
                        "max_txs": crate::mining::STREAM_C_MAX_TXS,
                        "reward": format!("0x{:x}", crate::mining::STREAM_C_REWARD),
                    },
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

    /// Mining statistics over the last `DASHBOARD_SAMPLE` blocks, per stream: how many
    /// blocks there were, the rate they came at, and how many of them paid this node's
    /// miner address. `earnings` is the block reward of those blocks at the current
    /// halving; a block that ends up red pays nothing, and neither the supply cap nor fee
    /// shares are counted.
    /// Parameters are ignored.
    pub(super) async fn irondag_get_mining_dashboard(
        &self,
        _params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        use crate::types::StreamType;
        const DASHBOARD_SAMPLE: usize = 100;

        #[derive(Default)]
        struct Stream {
            in_sample: u64,
            mined: u64,
            earnings: u128,
            fees: u128,
        }

        let blockchain = self.acquire_blockchain_read().await?;
        let total_blocks = blockchain.get_block_count() as u64;
        let tail = blockchain.get_blocks_tail(DASHBOARD_SAMPLE);
        drop(blockchain);

        // A node that does not mine has the zero address, which no block pays.
        let mine = (!self.miner_address.is_zero()).then_some(self.miner_address);
        let (mut a, mut b, mut c) = (Stream::default(), Stream::default(), Stream::default());
        for block in &tail {
            let header = &block.header;
            let stream = match header.stream_type {
                StreamType::StreamA => &mut a,
                StreamType::StreamB => &mut b,
                StreamType::StreamC => &mut c,
            };
            stream.in_sample += 1;
            if Some(header.coinbase) == mine {
                stream.mined += 1;
                stream.earnings += crate::mining::block_reward(
                    header.block_number,
                    header.stream_type,
                    header.hash_version,
                );
                if header.stream_type == StreamType::StreamC {
                    stream.fees += block.transactions.iter().map(|tx| tx.fee).sum::<u128>();
                }
            }
        }

        // Blocks per hour, from the time the sample spans. Under a second (or one
        // block) gives no rate.
        let first = tail.iter().map(|block| block.header.timestamp).min();
        let last = tail.iter().map(|block| block.header.timestamp).max();
        let span_secs = match (first, last) {
            (Some(first), Some(last)) => last.saturating_sub(first),
            _ => 0,
        };
        let per_hour = |count: u64| {
            if span_secs == 0 {
                0.0
            } else {
                count as f64 * 3600.0 / span_secs as f64
            }
        };
        let block_time = |time: std::time::Duration| time.as_secs_f64();
        let stream_json = |s: &Stream, time: std::time::Duration, reward: u128| {
            json!({
                "blocks_in_sample": s.in_sample,
                "blocks_mined": s.mined,
                "earnings": format!("0x{:x}", s.earnings),
                "hashrate_estimate_blocks_per_hour": per_hour(s.in_sample),
                "block_time_seconds": block_time(time),
                "reward_per_block": format!("0x{:x}", reward),
            })
        };
        let newest = tail
            .iter()
            .map(|b| &b.header)
            .max_by_key(|h| h.block_number);
        let reward = |stream| {
            newest.map_or(0, |header| {
                crate::mining::block_reward(header.block_number, stream, header.hash_version)
            })
        };
        let mut stream_c = stream_json(&c, crate::mining::STREAM_C_BLOCK_TIME, 0);
        stream_c["earnings"] = json!(format!("0x{:x}", c.fees));
        stream_c["fees_collected"] = json!(format!("0x{:x}", c.fees));

        Ok(json!({
            "total_blocks": total_blocks,
            "recent_sample_size": tail.len(),
            "sample_span_seconds": span_secs,
            "miner_address": mine.map(|address| format!("0x{}", hex::encode(address))),
            "streams": {
                "stream_a": stream_json(
                    &a,
                    crate::mining::STREAM_A_BLOCK_TIME,
                    reward(StreamType::StreamA),
                ),
                "stream_b": stream_json(
                    &b,
                    crate::mining::STREAM_B_BLOCK_TIME,
                    reward(StreamType::StreamB),
                ),
                "stream_c": stream_c,
            },
            "total_earnings_recent": format!("0x{:x}", a.earnings + b.earnings + c.fees),
            "fees_collected": format!("0x{:x}", c.fees),
        }))
    }

    /// Send a signed transaction to the mining pool
    pub(super) async fn irondag_send_raw_transaction(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        // Expect a single parameter: the transaction object
        let tx_value = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing transaction parameter".to_string(),
                data: None,
            })?;

        // Deserialize the transaction
        let tx = transaction_from_json(tx_value).map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("Invalid transaction format: {}", e),
            data: None,
        })?;

        // Verify nonce and balance. The signature is checked once, by the pool,
        // after these cheap checks.
        let from_addr = tx.from;
        let current_nonce = self.account_state(from_addr).await?.nonce;
        let balance = self.account_state(from_addr).await?.balance;

        if tx.nonce != current_nonce {
            return Err(JsonRpcError {
                code: -32000,
                message: format!(
                    "Invalid nonce: expected {}, got {}",
                    current_nonce, tx.nonce
                ),
                data: None,
            });
        }

        let total_cost = tx.value.checked_add(tx.fee).ok_or_else(|| JsonRpcError {
            code: -32000,
            message: "Transaction value + fee overflow".to_string(),
            data: None,
        })?;

        if balance < total_cost {
            return Err(JsonRpcError {
                code: -32000,
                message: format!(
                    "Insufficient balance: have {}, need {}",
                    balance, total_cost
                ),
                data: None,
            });
        }

        // Submit to mining manager
        if let Some(mining_mgr) = &self.mining_manager {
            mining_mgr
                .add_transaction(tx.clone())
                .await
                .map_err(|e| JsonRpcError {
                    code: -32603,
                    message: format!("Failed to add transaction: {}", e),
                    data: None,
                })?;
        } else {
            return Err(JsonRpcError {
                code: -32603,
                message: "Mining manager not available".to_string(),
                data: None,
            });
        }

        // Gossip it: without this a transaction reached a block only if this node
        // mined one.
        if let Some(ref network_manager) = self.network_manager {
            let _ = network_manager.broadcast_transaction(&tx).await;
        }

        // Return the transaction hash
        Ok(json!({ "hash": format!("0x{}", hex::encode(tx.hash)) }))
    }

    /// Get aggregated node status for desktop and monitoring clients
    pub(super) async fn irondag_get_node_status(&self) -> Result<Value, JsonRpcError> {
        // Blockchain stats
        let blockchain = self.acquire_blockchain_read().await?;
        let latest_block = blockchain.latest_block_number();
        let tx_count = blockchain.transaction_count();
        drop(blockchain);

        // Peer count
        let peer_count = if let Some(network_mgr) = &self.network_manager {
            network_mgr.peer_count()
        } else {
            0
        };

        // Mining status
        let is_mining = if let Some(mining_mgr) = &self.mining_manager {
            *mining_mgr.is_mining().read().await
        } else {
            false
        };

        Ok(json!({
            "height": latest_block,
            "tx_count": tx_count,
            "peer_count": peer_count,
            "is_mining": is_mining,
        }))
    }

    /// irondag_getPqAccountType - Get PQ account type from a transaction
    pub(super) async fn irondag_get_pq_account_type(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;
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

        let blockchain = self.acquire_blockchain_read().await?;
        // This is a simplified check. In a real scenario, you'd need to retrieve the full transaction
        // and then use `detect_pq_account_type_from_transaction`.
        // For now, we'll simulate by checking if a transaction with this hash exists and has a PQ signature.
        if let Some((_, tx, _)) = blockchain.get_transaction_by_hash(&tx_hash) {
            if let Some(pq_sig) = &tx.pq_signature {
                return Ok(Value::String(format!("{:?}", pq_sig.account_type)));
            }
        }
        Ok(Value::Null)
    }
}
