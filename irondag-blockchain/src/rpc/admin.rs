//! Test transactions and blocks, the faucet, time-locked transactions and snapshots.

use super::*;

impl RpcServer {
    /// irondag_create_test_transaction - Create and submit a test transaction (FOR TESTING ONLY)
    ///
    /// This method uses a hardcoded test key pair for testing purposes.
    /// WARNING: NOT FOR PRODUCTION USE - uses insecure test keys!
    ///
    /// Parameters: [from_address, to_address, value, fee]
    /// - from_address: Must be the test address derived from test key [2u8; 32]
    /// - to_address: Recipient address
    /// - value: Amount to send (hex string, e.g., "0x2386f26fc10000" = 0.01 IDAG)
    /// - fee: Transaction fee (hex string, optional, defaults to 0.01 IDAG)
    #[cfg(test)]
    pub(super) async fn irondag_create_test_transaction(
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

        // Parse parameters: [from_address, to_address, value, fee]
        let from_str = params_array
            .get(0)
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing 'from' address".to_string(),
                data: None,
            })?;
        let from = parse_address(from_str)?;

        let to_str = params_array
            .get(1)
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing 'to' address".to_string(),
                data: None,
            })?;
        let to = parse_address(to_str)?;

        let value_str = params_array
            .get(2)
            .and_then(|v| v.as_str())
            .unwrap_or("0x0");
        let value = parse_hex_number(value_str)? as u128;

        let fee_str = params_array
            .get(3)
            .and_then(|v| v.as_str())
            .unwrap_or("0x2386f26fc10000"); // 0.01 IDAG default fee
        let fee = parse_hex_number(fee_str)? as u128;

        // For testing: Use a known test key pair
        // WARNING: This is INSECURE and only for testing!
        // The test key is [2u8; 32] - DO NOT USE IN PRODUCTION
        let test_secret_key: [u8; 32] = [2u8; 32];

        // Derive address from test key
        use ed25519_dalek::SigningKey;
        let signing_key = SigningKey::from_bytes(&test_secret_key);
        let verifying_key = signing_key.verifying_key();
        let public_key_bytes: [u8; 32] = verifying_key.to_bytes();
        let test_address =
            crate::blockchain::Transaction::derive_address_from_public_key(&public_key_bytes);

        // Only sign if the from address matches the test key's address
        // Otherwise, return error (can't sign for arbitrary addresses)
        if from != test_address {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("Test transaction can only be created for test address 0x{}. Use that address as 'from'.", hex::encode(test_address)),
                data: None,
            });
        }

        // Get nonce and balance
        let nonce = self.account_state(from).await?.nonce;
        let balance = self.account_state(from).await?.balance;

        // Check balance
        let total_cost = value.checked_add(fee).ok_or_else(|| JsonRpcError {
            code: -32000,
            message: "Transaction value + fee overflow".to_string(),
            data: None,
        })?;

        if balance < total_cost {
            return Err(JsonRpcError {
                code: -32000,
                message: format!(
                    "Insufficient balance: have {}, need {} (value: {}, fee: {})",
                    balance, total_cost, value, fee
                ),
                data: None,
            });
        }

        // Create transaction
        let mut tx = crate::blockchain::Transaction::new(from, to, value, fee, nonce);

        // Sign the transaction
        tx = tx.sign(&test_secret_key);

        // Verify signature
        if !tx.verify_signature(1).unwrap_or(false) {
            // arg is block height (never genesis here), not chain id
            return Err(JsonRpcError {
                code: -32000,
                message: "Failed to create valid signature".to_string(),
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

        // Return transaction details
        Ok(json!({
            "hash": format!("0x{}", hex::encode(tx.hash)),
            "from": format!("0x{}", hex::encode(from)),
            "to": format!("0x{}", hex::encode(to)),
            "value": format!("0x{:x}", value),
            "fee": format!("0x{:x}", fee),
            "nonce": nonce,
            "testAddress": format!("0x{}", hex::encode(test_address)),
            "note": "This transaction was created with a test key pair. Fund the test address first."
        }))
    }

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

    /// irondag_addTestBlock - Manually add a test block (for demo purposes, bypasses mining)
    #[cfg(test)]
    pub(super) async fn irondag_add_test_block(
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

        // Parse block number
        let block_number = params_array
            .get(0)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid block_number parameter".to_string(),
                data: None,
            })?;

        // Parse transactions (optional - array of transaction objects or simplified format)
        // We'll need blockchain access for nonces, so get read lock first
        let blockchain_read = self.acquire_blockchain_read().await?;
        let transactions: Vec<crate::blockchain::Transaction> = if let Some(txs_value) =
            params_array.get(1)
        {
            if let Some(tx_array) = txs_value.as_array() {
                let mut txs = Vec::new();
                for tx_value in tx_array {
                    // Try to parse as full Transaction struct first
                    if let Ok(tx) =
                        serde_json::from_value::<crate::blockchain::Transaction>(tx_value.clone())
                    {
                        txs.push(tx);
                    } else if let Some(tx_obj) = tx_value.as_object() {
                        // Try to parse as simplified format (from irondag_createTestTransaction)
                        let from_str =
                            tx_obj.get("from").and_then(|v| v.as_str()).ok_or_else(|| {
                                JsonRpcError {
                                    code: -32602,
                                    message: "Missing 'from' field in transaction".to_string(),
                                    data: None,
                                }
                            })?;
                        let from = parse_address(from_str)?;

                        let to_str =
                            tx_obj.get("to").and_then(|v| v.as_str()).ok_or_else(|| {
                                JsonRpcError {
                                    code: -32602,
                                    message: "Missing 'to' field in transaction".to_string(),
                                    data: None,
                                }
                            })?;
                        let to = parse_address(to_str)?;

                        let value_str =
                            tx_obj
                                .get("value")
                                .and_then(|v| v.as_str())
                                .ok_or_else(|| JsonRpcError {
                                    code: -32602,
                                    message: "Missing 'value' field in transaction".to_string(),
                                    data: None,
                                })?;
                        let value = parse_hex_number(value_str)? as u128;

                        let fee_str = tx_obj.get("fee").and_then(|v| v.as_str()).unwrap_or("0x0");
                        let fee = parse_hex_number(fee_str)? as u128;

                        // Get nonce from blockchain if not provided in simplified format
                        let nonce = if let Some(nonce_val) = tx_obj.get("nonce") {
                            if let Some(nonce_str) = nonce_val.as_str() {
                                parse_hex_number(nonce_str)? as u64
                            } else if let Some(nonce_u64) = nonce_val.as_u64() {
                                nonce_u64
                            } else {
                                blockchain_read.get_nonce(from)
                            }
                        } else {
                            blockchain_read.get_nonce(from)
                        };

                        // Create transaction (unsigned, for demo)
                        let tx = crate::blockchain::Transaction::new(from, to, value, fee, nonce);
                        txs.push(tx);
                    } else {
                        // Try to get more info about what we received
                        let tx_type = if tx_value.is_null() {
                            "null"
                        } else if tx_value.is_string() {
                            "string"
                        } else if tx_value.is_number() {
                            "number"
                        } else if tx_value.is_boolean() {
                            "boolean"
                        } else if tx_value.is_array() {
                            "array"
                        } else {
                            "unknown"
                        };

                        return Err(JsonRpcError {
                            code: -32602,
                            message: format!("Invalid transaction format. Expected transaction object, got: {}. Transaction value: {}", tx_type, tx_value),
                            data: None,
                        });
                    }
                }
                txs
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        // Get parent hashes (optional - defaults to latest block)
        // Do this before dropping blockchain_read
        let parent_hashes: Vec<crate::types::Hash> =
            if let Some(parents_value) = params_array.get(2) {
                if let Some(parent_array) = parents_value.as_array() {
                    parent_array
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter_map(|s| parse_hash(s).ok())
                        .collect()
                } else {
                    Vec::new()
                }
            } else {
                // Default to latest block hash (use blockchain_read we already have)
                if let Some(latest_block) = blockchain_read.get_latest_block() {
                    vec![latest_block.hash]
                } else {
                    vec![] // Genesis block
                }
            };

        // Fork 1: the header commits the work its parents give. With an unknown
        // parent there is none, and add_block refuses the block below.
        let cumulative_work = blockchain_read.expected_cumulative_work(
            &parent_hashes,
            crate::types::StreamType::StreamA,
            4,
        );

        // Release read lock before write lock
        drop(blockchain_read);

        // Create block header
        // EIP-1559: Use initial base fee for RPC-generated blocks
        let mut header = crate::blockchain::BlockHeader::new(
            parent_hashes.clone(),
            block_number,
            crate::types::StreamType::StreamA, // Default to StreamA
            4,                                 // Default difficulty
            crate::mining::BASE_FEE_INITIAL,   // Initial base fee for EIP-1559
        );
        if let Some(work) = cumulative_work {
            header.cumulative_work = work;
        }

        // Create block
        let block = crate::blockchain::Block::new(header, transactions);

        // Add block to blockchain
        let mut blockchain = self.blockchain.write().await;
        match blockchain.add_block_unchecked(block.clone()).await {
            Ok(_) => {
                // Update forensic analyzer if available
                if let Some(forensic) = &self.forensic_analyzer {
                    let mut analyzer = forensic.write().await;
                    for tx in &block.transactions {
                        analyzer.index_transaction(tx, block_number);
                    }
                }

                Ok(serde_json::json!({
                    "success": true,
                    "block_hash": format!("0x{}", hex::encode(block.hash)),
                    "block_number": block_number,
                    "transaction_count": block.transactions.len(),
                    "message": "Block added successfully"
                }))
            }
            Err(e) => Err(JsonRpcError {
                code: -32603,
                message: format!("Failed to add block: {}", e),
                data: None,
            }),
        }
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
        // Compressing and writing the file need no chain lock.
        drop(blockchain);

        // Create snapshot
        let snapshot = crate::storage::BlockchainSnapshot {
            metadata: crate::storage::SnapshotMetadata {
                version: 1,
                block_number,
                block_hash,
                created_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                account_count: accounts_map.len(),
                block_count: recent_blocks.len(),
                state_size_bytes: 0,      // Will be calculated
                top_accounts: Vec::new(), // Will be calculated after accounts
            },
            accounts: accounts_map
                .iter()
                .map(|(addr, (balance, nonce))| crate::storage::AccountSnapshot {
                    address: *addr,
                    balance: *balance,
                    nonce: *nonce,
                    code: None,
                })
                .collect(),
            storage: vec![],
            blocks: recent_blocks,
        };

        let snapshot_dir = &self.snapshot_dir;

        // Create directory if it doesn't exist
        std::fs::create_dir_all(snapshot_dir).map_err(|e| JsonRpcError {
            code: -32603,
            message: format!("Failed to create snapshot directory: {}", e),
            data: None,
        })?;

        // Generate filename
        let filename = crate::storage::SnapshotManager::snapshot_filename(block_number);
        let filepath = snapshot_dir.join(&filename);

        // Save snapshot
        snapshot.save_to_file(&filepath).map_err(|e| JsonRpcError {
            code: -32603,
            message: format!("Failed to save snapshot: {}", e),
            data: None,
        })?;

        Ok(json!({
            "success": true,
            "filename": filename,
            "path": filepath.to_string_lossy(),
            "blockNumber": format!("0x{:x}", block_number),
            "blockHash": format!("0x{}", hex::encode(block_hash)),
            "accountCount": snapshot.metadata.account_count,
            "blockCount": snapshot.metadata.block_count,
            "createdAt": snapshot.metadata.created_at,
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

        let snapshot =
            crate::storage::BlockchainSnapshot::load_from_file(&filepath).map_err(|e| {
                JsonRpcError {
                    code: -32603,
                    message: format!("Failed to load snapshot: {}", e),
                    data: None,
                }
            })?;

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
