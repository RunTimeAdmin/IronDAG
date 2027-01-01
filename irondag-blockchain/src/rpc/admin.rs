//! The faucet, time-locked transactions and snapshots.

use super::*;

/// Run work on a snapshot file on a blocking thread. Compressing or reading a whole
/// snapshot can take seconds, which would hold up everything else a server thread does.
async fn snapshot_file_work<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, JsonRpcError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(format!("Snapshot work stopped: {}", e)))
        .map_err(|message| JsonRpcError {
            code: -32603,
            message,
            data: None,
        })
}

impl RpcServer {
    /// irondag_faucet - disabled.
    ///
    /// The old faucet wrote balances directly with `set_balance`. That mints coins
    /// outside consensus: other nodes never see them, so spending them splits the
    /// network. A testnet faucet must be a funded post-quantum account that sends
    /// ordinary signed transfers through `irondag_sendRawTransaction`.
    pub(super) async fn irondag_faucet(
        &self,
        _params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        Err(JsonRpcError {
            code: -32601,
            message:
                "Faucet minting is disabled. There is no faucet: testnet IDAG comes from mining"
                    .to_string(),
            data: None,
        })
    }

    /// irondag_createTimeLockedTransaction - Create a time-locked transaction
    pub(super) async fn irondag_create_time_locked_transaction(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params".to_string(),
            data: None,
        })?;

        let obj = params.as_object().ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Params must be an object".to_string(),
            data: None,
        })?;

        let from = parse_address(obj.get("from").and_then(|v| v.as_str()).ok_or_else(|| {
            JsonRpcError {
                code: -32602,
                message: "Missing 'from' address".to_string(),
                data: None,
            }
        })?)?;

        let to =
            parse_address(
                obj.get("to")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JsonRpcError {
                        code: -32602,
                        message: "Missing 'to' address".to_string(),
                        data: None,
                    })?,
            )?;

        let value =
            parse_hex_number(obj.get("value").and_then(|v| v.as_str()).unwrap_or("0x0"))? as u128;
        let fee =
            parse_hex_number(obj.get("fee").and_then(|v| v.as_str()).unwrap_or("0x0"))? as u128;

        let blockchain = self.acquire_blockchain_read().await?;
        let nonce = blockchain.get_nonce(from);

        let mut tx = Transaction::new(from, to, value, fee, nonce);

        // Set time-lock if provided
        if let Some(block_str) = obj.get("executeAtBlock").and_then(|v| v.as_str()) {
            let block = parse_hex_number(block_str)?;
            tx = tx.with_execute_at_block(block);
        }

        if let Some(timestamp_str) = obj.get("executeAtTimestamp").and_then(|v| v.as_str()) {
            let timestamp = parse_hex_number(timestamp_str)?;
            tx = tx.with_execute_at_timestamp(timestamp);
        }

        // Note: Transaction would need to be signed by the caller
        // This just creates the transaction structure

        Ok(json!({
            "transaction": {
                "hash": format!("0x{}", hex::encode(tx.hash)),
                "from": format!("0x{}", hex::encode(tx.from)),
                "to": format!("0x{}", hex::encode(tx.to)),
                "value": format!("0x{:x}", tx.value),
                "fee": format!("0x{:x}", tx.fee),
                "nonce": format!("0x{:x}", tx.nonce),
                "executeAtBlock": tx.execute_at_block.map(|b| format!("0x{:x}", b)),
                "executeAtTimestamp": tx.execute_at_timestamp.map(|t| format!("0x{:x}", t)),
            },
            "message": "Transaction created. Must be signed before sending."
        }))
    }

    /// irondag_getTimeLockedTransactions - Get pending time-locked transactions.
    /// Looks through the last `TIME_LOCK_SCAN_BLOCKS` blocks held in memory and
    /// returns at most `MAX_TIME_LOCKED_RESULTS`, oldest first.
    pub(super) async fn irondag_get_time_locked_transactions(
        &self,
        _params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let blockchain = self.acquire_blockchain_read().await?;
        let current_block = blockchain.latest_block_number();
        let current_timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut time_locked = Vec::new();
        blockchain.with_blocks(|all_blocks| {
            let start = all_blocks.len().saturating_sub(TIME_LOCK_SCAN_BLOCKS);
            for block in &all_blocks[start..] {
                for tx in &block.transactions {
                    if time_locked.len() >= MAX_TIME_LOCKED_RESULTS {
                        return;
                    }
                    if tx.execute_at_block.is_some() || tx.execute_at_timestamp.is_some() {
                        let is_ready = tx.is_ready_to_execute(current_block, current_timestamp);
                        time_locked.push(json!({
                            "hash": format!("0x{}", hex::encode(tx.hash)),
                            "from": format!("0x{}", hex::encode(tx.from)),
                            "to": format!("0x{}", hex::encode(tx.to)),
                            "value": format!("0x{:x}", tx.value),
                            "executeAtBlock": tx.execute_at_block.map(|b| format!("0x{:x}", b)),
                            "executeAtTimestamp": tx.execute_at_timestamp.map(|t| format!("0x{:x}", t)),
                            "isReady": is_ready,
                            "currentBlock": format!("0x{:x}", current_block),
                            "currentTimestamp": format!("0x{:x}", current_timestamp),
                        }));
                    }
                }
            }
        });

        Ok(json!({
            "timeLockedTransactions": time_locked,
            "count": time_locked.len(),
        }))
    }

    // ========== Snapshot RPC Methods ==========

    /// irondag_createSnapshot - Create a state snapshot
    pub(super) async fn irondag_create_snapshot(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        refuse_snapshot_directory(&params)?;
        let blockchain = self.acquire_blockchain_read().await?;

        // Get current block info
        let latest_block = blockchain.get_latest_block().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "No blocks in chain".to_string(),
            data: None,
        })?;

        let block_number = latest_block.header.block_number;
        let block_hash = latest_block.hash;

        // Collect account states
        let accounts_map = blockchain.get_all_accounts();

        // Get recent blocks (last 100 or all if fewer)
        let mut recent_blocks = blockchain.get_blocks_tail(100);
        recent_blocks.reverse();
        let database = blockchain.database().ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "This chain is not stored on disk".to_string(),
            data: None,
        })?;
        // Read under the chain lock, so balances, code and storage are of one block.
        let snapshot = crate::storage::SnapshotManager::new(&database)
            .create_snapshot(block_number, block_hash, &accounts_map, &recent_blocks)
            .map_err(|e| JsonRpcError {
                code: -32603,
                message: format!("Failed to create snapshot: {}", e),
                data: None,
            })?;
        // Compressing and writing the file need no chain lock.
        drop(blockchain);

        // Generate filename
        let filename = crate::storage::SnapshotManager::snapshot_filename(block_number);
        let filepath = self.snapshot_dir.join(&filename);

        let (snapshot_dir, path) = (self.snapshot_dir.clone(), filepath.clone());
        let metadata = snapshot_file_work(move || {
            // Create directory if it doesn't exist
            std::fs::create_dir_all(snapshot_dir)
                .map_err(|e| format!("Failed to create snapshot directory: {}", e))?;
            snapshot
                .save_to_file(&path)
                .map_err(|e| format!("Failed to save snapshot: {}", e))?;
            Ok(snapshot.metadata)
        })
        .await?;

        Ok(json!({
            "success": true,
            "filename": filename,
            "path": filepath.to_string_lossy(),
            "blockNumber": format!("0x{:x}", block_number),
            "blockHash": format!("0x{}", hex::encode(block_hash)),
            "accountCount": metadata.account_count,
            "blockCount": metadata.block_count,
            "createdAt": metadata.created_at,
            "message": "Snapshot created successfully"
        }))
    }

    /// irondag_listSnapshots - List available snapshots
    pub(super) async fn irondag_list_snapshots(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        refuse_snapshot_directory(&params)?;
        let snapshot_dir = &self.snapshot_dir;

        // Check if directory exists
        if !snapshot_dir.exists() {
            return Ok(json!({
                "snapshots": [],
                "count": 0,
                "message": "No snapshots directory found"
            }));
        }

        let snapshots =
            crate::storage::SnapshotManager::list_snapshots(snapshot_dir).map_err(|e| {
                JsonRpcError {
                    code: -32603,
                    message: format!("Failed to list snapshots: {}", e),
                    data: None,
                }
            })?;

        let snapshot_list: Vec<Value> = snapshots
            .iter()
            .map(|(filename, metadata)| {
                json!({
                    "filename": filename,
                    "blockNumber": format!("0x{:x}", metadata.block_number),
                    "blockHash": format!("0x{}", hex::encode(metadata.block_hash)),
                    "createdAt": metadata.created_at,
                    "accountCount": metadata.account_count,
                    "blockCount": metadata.block_count,
                    "version": metadata.version
                })
            })
            .collect();

        Ok(json!({
            "snapshots": snapshot_list,
            "count": snapshots.len(),
            "directory": snapshot_dir.to_string_lossy()
        }))
    }

    /// irondag_getSnapshotInfo - Get detailed info about a specific snapshot
    pub(super) async fn irondag_get_snapshot_info(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing params".to_string(),
            data: None,
        })?;

        // `filename`, as listSnapshots returns it. `path` is the old name and is
        // held to the same rule: a bare file name in the snapshots folder.
        let name = params
            .as_object()
            .and_then(|obj| obj.get("filename").or_else(|| obj.get("path")))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing filename parameter".to_string(),
                data: None,
            })?;
        let filepath = self.snapshot_dir.join(snapshot_file_name(name)?);

        let snapshot = snapshot_file_work(move || {
            crate::storage::BlockchainSnapshot::load_from_file(&filepath)
                .map_err(|e| format!("Failed to load snapshot: {}", e))
        })
        .await?;

        // PERF-02: Use pre-computed top_accounts from metadata (no recalculation needed)
        // For legacy snapshots without top_accounts, compute on-the-fly
        let top_accounts: Vec<Value> =
            if snapshot.metadata.top_accounts.is_empty() && !snapshot.accounts.is_empty() {
                // Fallback for legacy snapshots: compute on-the-fly
                let mut accounts_sorted: Vec<_> = snapshot.accounts.iter().collect();
                accounts_sorted.sort_by_key(|b| std::cmp::Reverse(b.balance));
                accounts_sorted
                    .iter()
                    .take(10)
                    .map(|acc| {
                        json!({
                            "address": format!("0x{}", hex::encode(acc.address)),
                            "balance": format!("0x{:x}", acc.balance),
                            "nonce": acc.nonce,
                            "hasCode": acc.code.is_some()
                        })
                    })
                    .collect()
            } else {
                // Use pre-computed top_accounts from metadata
                snapshot
                    .metadata
                    .top_accounts
                    .iter()
                    .map(|acc| {
                        json!({
                            "address": format!("0x{}", hex::encode(acc.address)),
                            "balance": format!("0x{:x}", acc.balance),
                            "nonce": acc.nonce,
                            "hasCode": acc.has_code
                        })
                    })
                    .collect()
            };

        Ok(json!({
            "metadata": {
                "version": snapshot.metadata.version,
                "blockNumber": format!("0x{:x}", snapshot.metadata.block_number),
                "blockHash": format!("0x{}", hex::encode(snapshot.metadata.block_hash)),
                "createdAt": snapshot.metadata.created_at,
                "accountCount": snapshot.metadata.account_count,
                "blockCount": snapshot.metadata.block_count,
                "stateSizeBytes": snapshot.metadata.state_size_bytes
            },
            "topAccounts": top_accounts,
            "storageEntryCount": snapshot.storage.len()
        }))
    }

    /// irondag_restoreSnapshot - Restore blockchain state from a snapshot
    /// CRIT-03: Requires authentication and path validation
    pub(super) async fn irondag_restore_snapshot(
        &self,
        _params: Option<Value>,
        api_key_header: Option<&str>,
    ) -> Result<Value, JsonRpcError> {
        // CRIT-03: Auth guard - require authentication for this sensitive operation
        if self.api_key_hash.is_some() {
            if !self.verify_api_key(
                &JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    method: "irondag_restoreSnapshot".to_string(),
                    params: None,
                    id: Some(serde_json::Value::Null),
                },
                api_key_header,
            ) {
                warn!("[AUDIT] Unauthorized attempt to restore snapshot");
                return Err(JsonRpcError {
                    code: RPC_UNAUTHORIZED,
                    message: "Unauthorized: Admin authentication required for snapshot restore"
                        .to_string(),
                    data: None,
                });
            }
        }

        // D3b: state is what executing the blocks produces. Writing a snapshot's
        // balances and nonces into the live chain and then adding its blocks on top
        // would give state no other node has, and break undoing those blocks.
        warn!("[AUDIT] Snapshot restore refused: not supported since D3b");
        Err(JsonRpcError {
            code: -32000,
            message: "Snapshot restore is not supported: state is derived from executing blocks. Sync from peers, or restore a copy of the data directory while the node is stopped.".to_string(),
            data: None,
        })
    }
}
