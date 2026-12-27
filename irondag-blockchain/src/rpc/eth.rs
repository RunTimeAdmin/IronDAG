//! Ethereum-compatible methods: `eth_*` and `net_*`.

use super::*;

impl RpcServer {
    /// eth_getBalance - Get balance for an address (LOCK-FREE via accounts DashMap)
    /// An account's committed balance and nonce. `accounts_cache` is the chain's
    /// account cache, which the chain fills as it reads accounts, so after a
    /// restart it holds only the accounts touched since. On a miss, read the chain,
    /// which loads the account from the database.
    /// The chain read waits at most `RPC_LOCK_TIMEOUT_MS`, like other reads.
    pub(super) async fn account_state(
        &self,
        address: Address,
    ) -> Result<crate::blockchain::AccountState, JsonRpcError> {
        if let Some(state) = self.accounts_cache.get(&address) {
            return Ok(*state);
        }
        Ok(self
            .acquire_blockchain_read()
            .await?
            .committed_account(address))
    }

    pub(super) async fn eth_get_balance(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;
        let params_arr = params.as_array().ok_or_else(missing_params_error)?;
        let address = extract_address_param(params_arr, 0)?;
        let balance = self.account_state(address).await?.balance;
        Ok(Value::String(format!("0x{:x}", balance)))
    }

    /// eth_getTransactionCount - Get nonce for an address (LOCK-FREE via accounts DashMap)
    pub(super) async fn eth_get_transaction_count(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;
        let params_arr = params.as_array().ok_or_else(missing_params_error)?;
        let address = extract_address_param(params_arr, 0)?;
        let nonce = self.account_state(address).await?.nonce;
        Ok(Value::String(format!("0x{:x}", nonce)))
    }

    /// eth_blockNumber - Get latest block number (LOCK-FREE via atomic)
    pub(super) async fn eth_block_number(&self) -> Result<Value, JsonRpcError> {
        // LOCK-FREE: Read directly from atomic cached block number
        // No blockchain lock acquisition required!
        // This is the CRITICAL FIX for RPC lock contention during aggressive mining
        let block_number = self.blockchain_cached_block_number.load(Ordering::Acquire);
        Ok(Value::String(format!("0x{:x}", block_number)))
    }

    /// eth_syncing: `false`, or while this node is catching up from a peer (a sync
    /// session has added enough blocks to pause mining) the block number it started
    /// from, its current one and the highest it has downloaded.
    pub(super) fn eth_syncing(&self) -> Value {
        let current = self.blockchain_cached_block_number.load(Ordering::Acquire);
        match self.mining_manager.as_ref().and_then(|m| m.sync_progress()) {
            Some((start, highest)) => json!({
                "startingBlock": format!("0x{:x}", start),
                "currentBlock": format!("0x{:x}", current),
                "highestBlock": format!("0x{:x}", highest.max(current)),
            }),
            None => Value::Bool(false),
        }
    }

    /// eth_getBlockByNumber - Get block by number
    pub(super) async fn eth_get_block_by_number(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;

        let block_num_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_param_error("block number"))?;

        let blockchain = self.acquire_blockchain_read().await?;

        let block = block_for_param(&blockchain, block_num_str)?;

        Ok(block.map_or(Value::Null, |b| {
            block_to_json(&b, blockchain.block_gas_used(&b))
        }))
    }

    /// eth_getLogs: the contract events of a block range, or of one block, that match
    /// an address and topic filter. Only applied blocks count, and every one with a
    /// number in the range does, where `eth_getBlockByNumber` gives one of them.
    ///
    /// The chain lock is taken again for each block number, so a wide search does not
    /// hold up new blocks, and the read timeout can end it in between.
    pub(super) async fn eth_get_logs(&self, params: Option<Value>) -> Result<Value, JsonRpcError> {
        let filter = params
            .as_ref()
            .and_then(|params| params.get(0))
            .and_then(Value::as_object)
            .ok_or_else(missing_params_error)?;
        let wanted = LogFilter::parse(filter)?;
        let given = |key: &str| filter.get(key).filter(|value| !value.is_null());
        let mut found = Vec::new();
        let mut size = 0;

        let blockchain = self.acquire_blockchain_read().await?;
        if let Some(hash) = given("blockHash") {
            if given("fromBlock").or(given("toBlock")).is_some() {
                return Err(rpc_error(
                    RPC_INVALID_PARAMS,
                    "Give blockHash, or fromBlock and toBlock, not both",
                ));
            }
            let hash = parse_hash(hash.as_str().ok_or_else(|| invalid_param_error("hash"))?)?;
            let block = blockchain
                .get_block_by_hash(&hash)
                .ok_or_else(|| rpc_error(RPC_BLOCK_NOT_FOUND, "Block not found"))?;
            let number = block.header.block_number;
            add_matching_logs(&blockchain, number, &hash, &wanted, &mut found, &mut size)?;
            return Ok(Value::Array(found));
        }

        let latest = block_number_for_param(&blockchain, None)?;
        let from = block_number_for_param(&blockchain, given("fromBlock"))?;
        let to = block_number_for_param(&blockchain, given("toBlock"))?;
        let tip = blockchain.last_applied_block().ok().flatten();
        drop(blockchain);

        for number in log_range(from, to, latest)? {
            tokio::task::yield_now().await;
            let blockchain = self.acquire_blockchain_read().await?;
            // New blocks go on top and change nothing below. A branch switch does: a
            // transaction can move to another block and be listed twice, or not at all.
            let same_branch = tip.is_none_or(|(position, hash)| {
                blockchain.applied_blocks().get(position as usize) == Some(&hash)
            });
            if !same_branch {
                return Err(rpc_error(
                    -32000,
                    "The chain switched branches during the search, please retry",
                ));
            }
            for hash in blockchain.applied_blocks_at(number) {
                add_matching_logs(&blockchain, number, &hash, &wanted, &mut found, &mut size)?;
            }
        }
        Ok(Value::Array(found))
    }

    /// eth_getBlockByHash - Get block by hash
    pub(super) async fn eth_get_block_by_hash(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;
        let params_arr = params.as_array().ok_or_else(missing_params_error)?;

        let hash = extract_hash_param(params_arr, 0)?;

        let blockchain = self.acquire_blockchain_read().await?;
        let block = blockchain.get_block_by_hash(&hash);

        Ok(block.map_or(Value::Null, |b| {
            block_to_json(&b, blockchain.block_gas_used(&b))
        }))
    }

    /// eth_getTransactionByHash - Get transaction by hash
    pub(super) async fn eth_get_transaction_by_hash(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;

        let hash_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_param_error("hash"))?;

        let hash = parse_hash(hash_str)?;

        let blockchain = self.acquire_blockchain_read().await?;

        if let Some((block, tx, _idx)) = blockchain.get_transaction_by_hash(&hash) {
            return Ok(tx_to_json(&tx, block.header.block_number));
        }

        Ok(Value::Null)
    }

    /// eth_sendTransaction - Send a transaction (Metamask compatible)
    ///
    /// Takes an Ethereum-style transaction object. An unsigned one is refused: the node
    /// holds no keys, and the chain takes post-quantum signatures only.
    pub(super) async fn eth_send_transaction(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;

        // Parse Ethereum-style transaction object
        let tx_obj = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_object())
            .ok_or_else(|| invalid_param_error("transaction"))?;

        // Production: reject unsigned eth_sendTransaction; require signed payload via eth_sendRawTransaction
        let has_signature = tx_obj.get("r").and_then(|v| v.as_str()).is_some()
            && tx_obj.get("s").and_then(|v| v.as_str()).is_some()
            && tx_obj.get("v").and_then(|v| v.as_u64()).is_some();
        if !self.allow_unsigned_eth_send && !has_signature {
            return Err(JsonRpcError {
                code: -32602,
                message: "Unsigned eth_sendTransaction is disabled in production. Use eth_sendRawTransaction with a signed payload.".to_string(),
                data: None,
            });
        }

        // Parse transaction fields (Ethereum format)
        let from_str = tx_obj
            .get("from")
            .and_then(|v| v.as_str())
            .ok_or_else(|| missing_param_error("from"))?;
        let from = parse_address(from_str)?;

        let to_str = tx_obj
            .get("to")
            .and_then(|v| v.as_str())
            .unwrap_or("0x0000000000000000000000000000000000000000");
        let to = parse_address(to_str)?;

        let value_str = tx_obj
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("0x0");
        let value = parse_hex_u128(value_str)?;

        let data_str = tx_obj.get("data").and_then(|v| v.as_str()).unwrap_or("0x");
        let data = if data_str.starts_with("0x") {
            hex::decode(&data_str[2..]).map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid data hex: {}", e),
                data: None,
            })?
        } else {
            hex::decode(data_str).map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid data hex: {}", e),
                data: None,
            })?
        };

        // Parse gas fields (Ethereum uses gasPrice or maxFeePerGas)
        let gas_price_str = tx_obj
            .get("gasPrice")
            .or_else(|| tx_obj.get("maxFeePerGas"))
            .and_then(|v| v.as_str())
            .unwrap_or("0x4a817c800"); // Default 20 gwei
        let gas_price = parse_hex_u128(gas_price_str)?;

        let gas_limit_str = tx_obj
            .get("gas")
            .and_then(|v| v.as_str())
            .unwrap_or("0x5208"); // Default 21,000
        let gas_limit = parse_hex_number(gas_limit_str)? as u64;

        // Calculate fee (gas_price * gas_limit)
        let fee = gas_price
            .checked_mul(gas_limit as u128)
            .ok_or_else(|| JsonRpcError {
                code: -32000,
                message: "Gas price * gas limit overflow".to_string(),
                data: None,
            })?;

        // Get nonce
        let nonce = if let Some(nonce_str) = tx_obj.get("nonce").and_then(|v| v.as_str()) {
            parse_hex_number(nonce_str)? as u64
        } else {
            self.account_state(from).await?.nonce
        };

        // Create transaction
        let mut tx = if !data.is_empty() {
            crate::blockchain::Transaction::with_data(
                from,
                to,
                value,
                fee,
                nonce,
                data.clone(),
                gas_limit,
            )
        } else {
            crate::blockchain::Transaction::new(from, to, value, fee, nonce)
        };

        // Verify balance first
        let balance = self.account_state(from).await?.balance;

        let total_cost = value.checked_add(fee).ok_or_else(|| JsonRpcError {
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

        // Check if ECDSA signature is provided (Metamask format - r, s, v)
        if let (Some(r_str), Some(s_str), Some(v_val)) = (
            tx_obj.get("r").and_then(|v| v.as_str()),
            tx_obj.get("s").and_then(|v| v.as_str()),
            tx_obj.get("v").and_then(|v| v.as_u64()),
        ) {
            // Parse r and s (32 bytes each, hex encoded)
            let r_bytes = if r_str.starts_with("0x") {
                hex::decode(&r_str[2..])
            } else {
                hex::decode(r_str)
            }
            .map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid r signature: {}", e),
                data: None,
            })?;

            let s_bytes = if s_str.starts_with("0x") {
                hex::decode(&s_str[2..])
            } else {
                hex::decode(s_str)
            }
            .map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid s signature: {}", e),
                data: None,
            })?;

            if r_bytes.len() != 32 || s_bytes.len() != 32 {
                return Err(JsonRpcError {
                    code: -32602,
                    message: "Invalid signature: r and s must be 32 bytes each".to_string(),
                    data: None,
                });
            }

            let mut r = [0u8; 32];
            r.copy_from_slice(&r_bytes);
            let mut s = [0u8; 32];
            s.copy_from_slice(&s_bytes);

            // Create ECDSA signature - use ORIGINAL v value (not normalized)
            // verify_ecdsa_signature will extract chain_id and recovery_id from v
            let ecdsa_sig = crate::blockchain::EcdsaSignature { r, s, v: v_val };

            // Set ECDSA signature in transaction
            tx.ecdsa_signature = Some(ecdsa_sig);

            // Submit to mining manager, which checks the signature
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

            // Return transaction hash
            return Ok(json!({
                "hash": format!("0x{}", hex::encode(tx.hash)),
                "from": format!("0x{}", hex::encode(from)),
                "to": format!("0x{}", hex::encode(to)),
                "value": format!("0x{:x}", value),
                "gas": format!("0x{:x}", gas_limit),
                "gasPrice": format!("0x{:x}", gas_price),
                "nonce": format!("0x{:x}", nonce),
            }));
        }

        // No signature provided - return error
        Err(JsonRpcError {
            code: -32602,
            message: "Missing signature (r, s, v). Metamask should provide these fields."
                .to_string(),
            data: None,
        })
    }

    /// eth_sendRawTransaction - Send a raw signed transaction
    ///
    /// This method accepts a raw signed transaction in RLP-encoded hex format.
    /// MetaMask sends transactions this way after signing them.
    pub(super) async fn eth_send_raw_transaction(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;

        // Every transaction this method decodes is signed with ECDSA, which the
        // chain refuses unless a test build allows classical signatures. Say so
        // before decoding it, rather than fail later on its nonce, balance or pool.
        if !self
            .acquire_blockchain_read()
            .await?
            .allow_classical_signatures()
        {
            return Err(JsonRpcError {
                code: RPC_INVALID_TX,
                message: ECDSA_REFUSED.to_string(),
                data: None,
            });
        }

        let raw_tx_hex = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_param_error("raw transaction"))?;

        // Decode hex (remove 0x prefix if present)
        let raw_tx_bytes = if raw_tx_hex.starts_with("0x") {
            hex::decode(&raw_tx_hex[2..])
        } else {
            hex::decode(raw_tx_hex)
        }
        .map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("Invalid hex encoding: {}", e),
            data: None,
        })?;

        // EIP-2718: Detect typed transaction vs legacy
        // Typed transactions have first byte <= 0x7f (the transaction type)
        // Legacy transactions start with RLP list encoding (0xc0-0xff)
        let (tx_type, rlp_bytes): (u8, &[u8]) =
            if !raw_tx_bytes.is_empty() && raw_tx_bytes[0] <= 0x7f {
                // Typed transaction: first byte is tx type, rest is RLP
                (raw_tx_bytes[0], &raw_tx_bytes[1..])
            } else {
                // Legacy transaction (type 0): entire slice is RLP
                (0u8, raw_tx_bytes.as_slice())
            };

        // Decode RLP transaction
        // MetaMask sends: RLP([nonce, gasPrice, gasLimit, to, value, data, v, r, s])
        // Or for EIP-1559: RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, v, r, s])

        use alloy_rlp::Decodable;

        // Helper to decode RLP list items with proper error handling
        fn decode_rlp_item<T: Decodable>(
            data: &mut &[u8],
            field_name: &str,
        ) -> Result<T, JsonRpcError> {
            T::decode(data).map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid {}: {}", field_name, e),
                data: None,
            })
        }

        // Helper to decode u64 from RLP bytes (handles variable-length encoding)
        fn decode_u64_from_bytes(data: &mut &[u8], field_name: &str) -> Result<u64, JsonRpcError> {
            let bytes: Vec<u8> = decode_rlp_item(data, field_name)?;
            if bytes.is_empty() {
                return Ok(0);
            }
            if bytes.len() > 8 {
                return Err(JsonRpcError {
                    code: -32602,
                    message: format!("{} too large", field_name),
                    data: None,
                });
            }
            let mut buf = [0u8; 8];
            buf[8 - bytes.len()..].copy_from_slice(&bytes);
            Ok(u64::from_be_bytes(buf))
        }

        // Helper to decode u128 from RLP bytes
        fn decode_u128_from_bytes(
            data: &mut &[u8],
            field_name: &str,
        ) -> Result<u128, JsonRpcError> {
            let bytes: Vec<u8> = decode_rlp_item(data, field_name)?;
            if bytes.is_empty() {
                return Ok(0);
            }
            if bytes.len() > 16 {
                return Err(JsonRpcError {
                    code: -32602,
                    message: format!("{} too large", field_name),
                    data: None,
                });
            }
            let mut buf = [0u8; 16];
            buf[16 - bytes.len()..].copy_from_slice(&bytes);
            Ok(u128::from_be_bytes(buf))
        }

        // Create a cursor for decoding - alloy-rlp advances the slice as it decodes
        let mut data = rlp_bytes;

        // Parse transaction based on type
        // Legacy (type 0): [nonce, gasPrice, gasLimit, to, value, data, v, r, s]
        // EIP-1559 (type 2): [chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, yParity, r, s]

        let (nonce, gas_price, gas_limit): (u64, u128, u64) = if tx_type == 0x02 {
            // EIP-1559: first field is chainId
            let _chain_id: u64 = decode_u64_from_bytes(&mut data, "chainId")?;
            let nonce = decode_u64_from_bytes(&mut data, "nonce")?;
            let _max_priority_fee: u128 =
                decode_u128_from_bytes(&mut data, "maxPriorityFeePerGas")?;
            let max_fee: u128 = decode_u128_from_bytes(&mut data, "maxFeePerGas")?;
            let gas_limit = decode_u64_from_bytes(&mut data, "gasLimit")?;
            // Use max_fee as gas_price for EIP-1559 (TODO: proper base fee calculation)
            (nonce, max_fee, gas_limit)
        } else {
            // Legacy transaction
            let nonce = decode_u64_from_bytes(&mut data, "nonce")?;
            let gas_price = decode_u128_from_bytes(&mut data, "gasPrice")?;
            let gas_limit = decode_u64_from_bytes(&mut data, "gasLimit")?;
            (nonce, gas_price, gas_limit)
        };

        let to_bytes: Vec<u8> = decode_rlp_item(&mut data, "to")?;

        let to = if to_bytes.is_empty() {
            [0u8; 20] // Contract deployment
        } else if to_bytes.len() == 20 {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&to_bytes);
            addr
        } else {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("Invalid to address length: {}", to_bytes.len()),
                data: None,
            });
        };

        let value: u128 = decode_u128_from_bytes(&mut data, "value")?;

        let tx_data: Vec<u8> = decode_rlp_item(&mut data, "data")?;

        // For EIP-1559, skip access_list before signature fields
        if tx_type == 0x02 {
            // access_list is an RLP list of tuples (address, storage_keys)
            // We decode but don't use it (TODO: implement access list support)
            let _access_list: Vec<u8> = decode_rlp_item(&mut data, "accessList")?;
        }

        // Decode signature fields
        // EIP-1559 uses yParity (0 or 1), legacy uses v (may include chain_id per EIP-155)
        let v: u64 = decode_u64_from_bytes(&mut data, "yParity/v")?;

        let r_bytes: Vec<u8> = decode_rlp_item(&mut data, "r")?;

        let s_bytes: Vec<u8> = decode_rlp_item(&mut data, "s")?;

        // Ensure r and s are 32 bytes
        if r_bytes.len() > 32 || s_bytes.len() > 32 {
            return Err(JsonRpcError {
                code: -32602,
                message: "Invalid signature: r or s too long".to_string(),
                data: None,
            });
        }

        let mut r = [0u8; 32];
        let mut s = [0u8; 32];

        // Pad left with zeros if needed
        r[32 - r_bytes.len()..].copy_from_slice(&r_bytes);
        s[32 - s_bytes.len()..].copy_from_slice(&s_bytes);

        // Extract chain_id from v if EIP-155 (legacy only)
        // For EIP-1559, chain_id is in the transaction body, v is just yParity (0 or 1)
        let extracted_chain_id = if tx_type == 0x02 {
            // EIP-1559: chain_id was already decoded and validated earlier
            // yParity is just 0 or 1, no chain_id encoding
            Some(self.chain_id)
        } else if v >= 35 {
            let chain_id = (v - 35) / 2;
            if chain_id != self.chain_id {
                return Err(JsonRpcError {
                    code: -32000,
                    message: format!(
                        "Invalid Chain ID: transaction signed for chain {}, but node expects {}",
                        chain_id, self.chain_id
                    ),
                    data: Some(json!({
                        "expected_chain_id": self.chain_id,
                        "received_chain_id": chain_id,
                        "hint": "Make sure MetaMask is connected to the correct network"
                    })),
                });
            }
            Some(chain_id)
        } else {
            None
        };

        // Calculate fee
        let fee = gas_price
            .checked_mul(gas_limit as u128)
            .ok_or_else(|| JsonRpcError {
                code: -32000,
                message: "Gas price * gas limit overflow".to_string(),
                data: None,
            })?;

        // Create transaction
        let mut tx = if !tx_data.is_empty() {
            crate::blockchain::Transaction::with_data(
                Address::zero(), // from will be recovered from signature
                Address(to),
                value,
                fee,
                nonce,
                tx_data,
                gas_limit,
            )
        } else {
            crate::blockchain::Transaction::new(
                Address::zero(), // from will be recovered from signature
                Address(to),
                value,
                fee,
                nonce,
            )
        };

        // Set chain_id for EIP-155 replay protection
        tx.chain_id = extracted_chain_id;

        // Set ECDSA signature - IMPORTANT: Store ORIGINAL v value, not normalized
        // verify_ecdsa_signature will extract chain_id and recovery_id from the original v
        let ecdsa_sig = crate::blockchain::EcdsaSignature {
            r,
            s,
            v, // Use ORIGINAL v value (2710 for chain_id 1337), not v_normalized
        };
        tx.ecdsa_signature = Some(ecdsa_sig.clone());

        // Recover sender address from signature BEFORE verification
        let recovered_address =
            tx.recover_ecdsa_address(&ecdsa_sig)
                .ok_or_else(|| JsonRpcError {
                    code: -32000,
                    message: "Invalid signature: could not recover sender address".to_string(),
                    data: None,
                })?;

        // Set the recovered address on the transaction
        tx.from = recovered_address;

        // CRITICAL: Set the transaction hash to the hash of the RAW SIGNED BYTES
        // This ensures it matches what ethers.js/MetaMask expects
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        hasher.update(&raw_tx_bytes);
        let signed_tx_hash = hasher.finalize();
        let mut hash_array = [0u8; 32];
        hash_array.copy_from_slice(&signed_tx_hash);
        tx.hash = Hash(hash_array);

        // Verify balance and nonce. The signature is checked once, by the pool,
        // after these cheap checks.
        let balance = self.account_state(tx.from).await?.balance;
        let current_nonce = self.account_state(tx.from).await?.nonce;

        let total_cost = value.checked_add(fee).ok_or_else(|| JsonRpcError {
            code: -32000,
            message: "Transaction value + fee overflow".to_string(),
            data: None,
        })?;

        if tx.nonce != current_nonce {
            return Err(JsonRpcError {
                code: -32000,
                message: format!(
                    "Invalid nonce: expected {}, got {}",
                    current_nonce, tx.nonce
                ),
                data: Some(json!({
                    "expected_nonce": current_nonce,
                    "received_nonce": tx.nonce,
                    "hint": "Nonce must match the current transaction count for this address"
                })),
            });
        }

        if balance < total_cost {
            return Err(JsonRpcError {
                code: -32000,
                message: format!(
                    "Insufficient balance: have {}, need {}",
                    balance, total_cost
                ),
                data: Some(json!({
                    "balance": balance,
                    "required": total_cost,
                    "value": value,
                    "fee": fee,
                    "hint": "Sender does not have enough balance to cover transaction value + fee"
                })),
            });
        }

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

        if let Some(ref network_manager) = self.network_manager {
            let _ = network_manager.broadcast_transaction(&tx).await;
        }

        Ok(Value::String(format!("0x{}", hex::encode(tx.hash))))
    }

    /// eth_getBlockTransactionCountByNumber - Get transaction count in block
    pub(super) async fn eth_get_block_transaction_count_by_number(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;

        let block_num_str = params
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_param_error("block number"))?;

        let blockchain = self.acquire_blockchain_read().await?;
        let block = block_for_param(&blockchain, block_num_str)?;

        let count = block.map(|b| b.transactions.len()).unwrap_or(0);
        Ok(Value::String(format!("0x{:x}", count)))
    }

    /// net_peerCount - Get connected peer count
    pub(super) async fn net_peer_count(&self) -> Result<Value, JsonRpcError> {
        if let Some(network_mgr) = &self.network_manager {
            let peer_count = network_mgr.peer_count();
            Ok(Value::String(format!("0x{:x}", peer_count)))
        } else {
            // Fallback if network manager not set
            Ok(Value::String("0x0".to_string()))
        }
    }

    // =========================================================================
    // === IRONDAG EXTENSION METHODS ======================================
    // =========================================================================
    // These methods provide blockchain-specific functionality beyond the
    // standard Ethereum JSON-RPC API. They include:
    // - DAG/TPS statistics and monitoring
    // - Mining control
    // - Snapshot management
    // =========================================================================

    /// eth_getCode - Get contract code at address
    pub(super) async fn eth_get_code(&self, params: Option<Value>) -> Result<Value, JsonRpcError> {
        let params = params.ok_or_else(missing_params_error)?;
        let params_arr = params.as_array().ok_or_else(missing_params_error)?;

        let address = extract_address_param(params_arr, 0)?;

        let blockchain = self.acquire_blockchain_read().await?;
        if let Some(executor) = blockchain.evm_executor() {
            if let Some(code) = executor.get_contract_code(address) {
                return Ok(Value::String(format!("0x{}", hex::encode(code))));
            }
        }

        Ok(Value::String("0x".to_string()))
    }

    /// eth_gasPrice - Get current gas price (legacy compatibility)
    /// Returns base fee + suggested priority fee for legacy transactions
    pub(super) async fn eth_gas_price(&self) -> Result<Value, JsonRpcError> {
        // EIP-1559: Return base fee + small priority fee for legacy compatibility
        let blockchain = self.acquire_blockchain_read().await?;
        let gas_price = super::suggested_gas_price(&blockchain);
        Ok(Value::String(format!("0x{:x}", gas_price)))
    }

    /// eth_maxPriorityFeePerGas - Get max priority fee (EIP-1559)
    /// Returns the suggested priority fee (tip) for miners
    pub(super) async fn eth_max_priority_fee_per_gas(&self) -> Result<Value, JsonRpcError> {
        // EIP-1559: Return suggested priority fee (0.1 Gwei)
        // This is a fixed suggestion; in production could be based on recent block congestion
        let priority_fee = 100_000_000u128; // 0.1 Gwei
        Ok(Value::String(format!("0x{:x}", priority_fee)))
    }

    /// eth_feeHistory - Get historical gas fees (EIP-1559)
    pub(super) async fn eth_fee_history(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        // Parse params: [blockCount, newestBlock, rewardPercentiles]
        let _params = params.unwrap_or(serde_json::json!([1, "latest", []]));

        // EIP-1559: Return real base fee history from recent blocks
        let blockchain = self.acquire_blockchain_read().await?;
        let tail = blockchain.get_blocks_tail(10);

        // Most recent first
        let mut recent_blocks: Vec<_> = tail.iter().collect();
        recent_blocks.sort_by_key(|b| b.header.block_number);
        recent_blocks.reverse();

        // Build base fee history (oldest first)
        let mut base_fee_per_gas: Vec<String> = recent_blocks
            .iter()
            .rev()
            .map(|b| format!("0x{:x}", b.header.base_fee_per_gas))
            .collect();

        // If no blocks, use initial base fee
        if base_fee_per_gas.is_empty() {
            base_fee_per_gas.push(format!("0x{:x}", crate::mining::BASE_FEE_INITIAL));
        }

        // Calculate gas used ratios (simplified: actual gas / gas limit)
        let gas_used_ratio: Vec<f64> = recent_blocks
            .iter()
            .rev()
            .map(|b| {
                let gas_used = blockchain.block_gas_used(b);
                let gas_limit = match b.header.stream_type {
                    crate::types::StreamType::StreamA => crate::mining::STREAM_A_GAS_LIMIT,
                    crate::types::StreamType::StreamB => crate::mining::STREAM_B_GAS_LIMIT,
                    crate::types::StreamType::StreamC => crate::mining::STREAM_C_GAS_LIMIT,
                };
                if gas_limit > 0 {
                    (gas_used as f64) / (gas_limit as f64)
                } else {
                    0.5
                }
            })
            .collect();

        // If no blocks, use default ratio
        let gas_used_ratio = if gas_used_ratio.is_empty() {
            vec![0.5]
        } else {
            gas_used_ratio
        };

        // Oldest block number
        let oldest_block = recent_blocks
            .last()
            .map(|b| b.header.block_number)
            .unwrap_or(1);

        Ok(json!({
            "oldestBlock": format!("0x{:x}", oldest_block),
            "baseFeePerGas": base_fee_per_gas,
            "gasUsedRatio": gas_used_ratio,
            "reward": [["0x5f5e100"]] // 0.1 Gwei suggested priority fee
        }))
    }

    /// eth_estimateGas - Estimate gas for a transaction via EVM dry-run simulation.
    /// Falls back to heuristics for simple transfers (no data).
    pub(super) async fn eth_estimate_gas(
        &self,
        params: Option<Value>,
    ) -> Result<Value, JsonRpcError> {
        let params = params.unwrap_or(Value::Array(vec![]));
        let call_obj = params
            .as_array()
            .and_then(|a| a.get(0))
            .and_then(|v| v.as_object());

        // Every estimate includes the default scheme's signature surcharge.
        let surcharge = crate::blockchain::estimate_signature_surcharge();
        let call_data = call_obj.and_then(call_data_param);

        // A plain transfer needs no EVM, unless from Fork 6 on it goes to a contract,
        // whose code then runs (EVM-6).
        let has_data = call_data
            .map(|s| s != "0x" && !s.is_empty())
            .unwrap_or(false);
        if !has_data {
            let to = call_obj
                .and_then(|o| o.get("to"))
                .and_then(|v| v.as_str())
                .map(parse_address)
                .transpose()?;
            let runs_code = match to {
                Some(to) => {
                    let bc = self.acquire_blockchain_read().await?;
                    bc.evm_enabled
                        && bc.transfer_runs_code(to, bc.latest_block_number().saturating_add(1))
                }
                None => false,
            };
            if !runs_code {
                return Ok(Value::String(format!(
                    "0x{:x}",
                    crate::blockchain::NATIVE_TRANSFER_GAS + surcharge
                )));
            }
        }

        // Contract call or deployment: simulate via EVM read-only execution
        let call_obj = call_obj.ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid params: expected call object".to_string(),
            data: None,
        })?;
        let from = call_obj
            .get("from")
            .and_then(|v| v.as_str())
            .map(parse_address)
            .transpose()?
            .unwrap_or(Address::zero());
        let to = call_obj
            .get("to")
            .and_then(|v| v.as_str())
            .map(parse_address)
            .transpose()?
            .unwrap_or(Address::zero());
        let value = call_obj
            .get("value")
            .and_then(|v| v.as_str())
            .map(parse_hex_u128)
            .transpose()?
            .unwrap_or(0);
        let data_str = call_data.unwrap_or("0x");
        let data = if data_str.starts_with("0x") {
            hex::decode(&data_str[2..]).unwrap_or_default()
        } else {
            hex::decode(data_str).unwrap_or_default()
        };
        let gas_limit = call_obj
            .get("gas")
            .or_else(|| call_obj.get("gasLimit"))
            .and_then(|v| v.as_str())
            .map(parse_hex_u128)
            .transpose()?
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(10_000_000)
            .min(crate::blockchain::MAX_BLOCK_GAS);

        let simulated = simulate_off_lock(
            &self.blockchain,
            Duration::from_millis(RPC_LOCK_TIMEOUT_MS),
            |executor| {
                let nonce = executor.get_account_nonce(from);
                Transaction::with_data(from, to, value, 0, nonce, data.clone(), gas_limit)
            },
        )
        .await;
        match simulated {
            Ok(Ok(result)) => {
                // Add 10% safety buffer on top of actual gas used
                let estimate = result
                    .gas_used
                    .saturating_add(result.gas_used / 10)
                    .max(21_000)
                    .saturating_add(surcharge);
                return Ok(Value::String(format!("0x{:x}", estimate)));
            }
            Err(SimulateError::Busy) => {
                return Err(JsonRpcError {
                    code: -32000,
                    message: "Node busy (mining in progress), please retry".to_string(),
                    data: None,
                })
            }
            // No EVM, a refused call, or a state that kept moving: the heuristic.
            _ => {}
        }

        // Heuristic fallback (EVM unavailable or simulation failed)
        let data_len = call_data
            .map(|s| {
                if s.starts_with("0x") {
                    (s.len() - 2) / 2
                } else {
                    s.len() / 2
                }
            })
            .unwrap_or(0);
        let gas_estimate = 50_000u64
            .saturating_add((data_len as u64).saturating_mul(68))
            .min(2_000_000)
            .saturating_add(surcharge);

        Ok(Value::String(format!("0x{:x}", gas_estimate)))
    }

    /// eth_call - Execute a contract call without creating a transaction
    pub(super) async fn eth_call(&self, params: Option<Value>) -> Result<Value, JsonRpcError> {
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

        // Parse call object
        let call_obj = params_array
            .get(0)
            .and_then(|v| v.as_object())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Invalid call parameter".to_string(),
                data: None,
            })?;

        let to_str = call_obj
            .get("to")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing 'to' address".to_string(),
                data: None,
            })?;
        let to = parse_address(to_str)?;

        let data_str = call_obj
            .get("data")
            .and_then(|v| v.as_str())
            .unwrap_or("0x");
        let data = if data_str.starts_with("0x") {
            hex::decode(&data_str[2..]).map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid data hex: {}", e),
                data: None,
            })?
        } else {
            hex::decode(data_str).map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("Invalid data hex: {}", e),
                data: None,
            })?
        };

        let from = call_obj
            .get("from")
            .and_then(|v| v.as_str())
            .map(|s| parse_address(s))
            .transpose()?
            .unwrap_or(Address::zero());

        let value_str = call_obj
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("0x0");
        let value = parse_hex_u128(value_str)?;

        let gas_limit = call_obj
            .get("gas")
            .or_else(|| call_obj.get("gasLimit"))
            .and_then(|v| v.as_str())
            .map(parse_hex_u128)
            .transpose()?
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(1_000_000)
            .min(crate::blockchain::MAX_BLOCK_GAS);

        // The EVM is the source of truth for contract calls: no selector matching.
        let call = simulate_off_lock(
            &self.blockchain,
            Duration::from_millis(RPC_LOCK_TIMEOUT_MS),
            |executor| {
                let nonce = executor.get_account_nonce(from);
                // No fee for a call.
                Transaction::with_data(from, to, value, 0, nonce, data.clone(), gas_limit)
            },
        )
        .await;
        match call {
            Ok(Ok(result)) => Ok(Value::String(format!("0x{}", hex::encode(result.output)))),
            Ok(Err(e)) => Err(JsonRpcError {
                code: -32000,
                message: format!("Contract call failed: {}", e),
                data: None,
            }),
            Err(SimulateError::Busy) => Err(JsonRpcError {
                code: -32000,
                message: "Node busy (mining in progress), please retry".to_string(),
                data: None,
            }),
            Err(SimulateError::NoEvm) => Err(JsonRpcError {
                code: -32603,
                message: "EVM is not enabled".to_string(),
                data: None,
            }),
            Err(SimulateError::StateMoved) => Err(JsonRpcError {
                code: -32000,
                message: "The chain state changed while the call ran, please retry".to_string(),
                data: None,
            }),
        }
    }

    /// eth_getStorageAt - Get contract storage value at specific position
    pub(super) async fn eth_get_storage_at(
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
            message: "Params must be an array".to_string(),
            data: None,
        })?;

        if params_array.len() < 2 {
            return Err(JsonRpcError {
                code: -32602,
                message: "Missing parameters: address and position required".to_string(),
                data: None,
            });
        }

        // Parse contract address
        let address_str = params_array[0].as_str().ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid address format".to_string(),
            data: None,
        })?;

        let address = parse_address(address_str)?;

        // Parse storage position
        let position_str = params_array[1].as_str().ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Invalid position format".to_string(),
            data: None,
        })?;

        let position = if position_str.starts_with("0x") {
            &position_str[2..]
        } else {
            position_str
        };

        // Handle short hex (e.g., "0" -> "00", "1" -> "01") - Ethereum compatibility
        let position_padded = if position.len() % 2 == 1 {
            format!("0{}", position)
        } else if position.is_empty() {
            "00".to_string()
        } else {
            position.to_string()
        };

        // Parse position as 32-byte storage key
        let position_bytes = hex::decode(&position_padded).map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("Invalid position hex: {}", e),
            data: None,
        })?;

        // Ensure position is 32 bytes (pad with leading zeros if necessary)
        let mut storage_key = [0u8; 32];
        if position_bytes.len() <= 32 {
            let start_pos = 32 - position_bytes.len();
            storage_key[start_pos..].copy_from_slice(&position_bytes);
        } else {
            return Err(JsonRpcError {
                code: -32602,
                message: "Storage position too long (max 32 bytes)".to_string(),
                data: None,
            });
        }

        // Get storage from blockchain
        let blockchain = self.acquire_blockchain_read().await?;
        if !blockchain.evm_enabled {
            return Err(JsonRpcError {
                code: -32603,
                message: "EVM is not enabled".to_string(),
                data: None,
            });
        }

        if let Some(executor) = blockchain.evm_executor() {
            let storage_value = executor
                .get_contract_storage(address, &storage_key)
                .unwrap_or(vec![0u8; 32]); // Return 32 zero bytes if not found

            // Return as hex string (32 bytes)
            Ok(Value::String(format!("0x{}", hex::encode(storage_value))))
        } else {
            Err(JsonRpcError {
                code: -32603,
                message: "EVM executor not available".to_string(),
                data: None,
            })
        }
    }

    /// eth_getTransactionReceipt - Get transaction receipt
    pub(super) async fn eth_get_transaction_receipt(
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
                message: "Invalid transaction hash parameter".to_string(),
                data: None,
            })?;

        let tx_hash = parse_hash(hash_str)?;
        debug!(
            "RPC: eth_getTransactionReceipt searching for {}",
            hex::encode(tx_hash)
        );

        let blockchain = self.acquire_blockchain_read().await?;
        let found_tx = blockchain
            .get_transaction_by_hash(&tx_hash)
            .map(|(block, tx, idx)| (tx, block.header.block_number, idx, block.hash));
        drop(blockchain);

        if let Some((tx, block_number, index, block_hash)) = found_tx {
            // Re-acquire read lock to get receipt and cumulative gas from same snapshot
            let blockchain_ref = self.acquire_blockchain_read().await?;

            // Look up the persisted execution receipt (real gas_used, status, logs)
            let receipt = blockchain_ref.get_tx_receipt(&tx_hash);

            let gas_used = receipt.as_ref().map(|r| r.gas_used).unwrap_or_else(|| {
                // Fallback for blocks processed before receipt tracking was added
                if tx.data.is_empty() {
                    21_000
                } else {
                    tx.gas_limit
                }
            });

            // Price per gas the payer was charged; gasUsed times it is the fee paid.
            let effective_gas_price = receipt
                .as_ref()
                .map(|r| r.effective_gas_price)
                .unwrap_or_else(|| tx.fee / u128::from(tx.gas_limit.max(1)));

            let status = if receipt.as_ref().map(|r| r.success).unwrap_or(true) {
                "0x1"
            } else {
                "0x0"
            };

            let contract_address = receipt
                .as_ref()
                .and_then(|r| r.contract_address)
                .map(|addr| Value::String(format!("0x{}", hex::encode(addr))))
                .unwrap_or(Value::Null);

            // Build logs array from receipt
            let logs_json: Vec<Value> = match &receipt {
                Some(r) if !r.logs.is_empty() => blockchain_ref
                    .block_logs(&block_hash)
                    .iter()
                    .filter(|log| log.tx_hash == tx_hash)
                    .map(|log| log_to_json(block_number, &block_hash, log))
                    .collect(),
                _ => Vec::new(),
            };

            // Cumulative gas: sum receipts for all txs up to this index in the block
            let mut cumulative_gas_used = 0u64;
            if let Some(block) = blockchain_ref.get_block_by_hash(&block_hash) {
                for (i, btx) in block.transactions.iter().enumerate() {
                    let tx_gas = blockchain_ref
                        .get_tx_receipt(&btx.hash)
                        .map(|r| r.gas_used)
                        .unwrap_or(if btx.data.is_empty() {
                            21_000
                        } else {
                            btx.gas_limit
                        });
                    cumulative_gas_used = cumulative_gas_used.saturating_add(tx_gas);
                    if i == index {
                        break;
                    }
                }
            }
            drop(blockchain_ref);

            Ok(json!({
                "transactionHash": format!("0x{}", hex::encode(tx_hash)),
                "transactionIndex": format!("0x{:x}", index),
                "blockNumber": format!("0x{:x}", block_number),
                "blockHash": format!("0x{}", hex::encode(block_hash)),
                "from": format!("0x{}", hex::encode(tx.from)),
                "to": if tx.to.is_zero() { Value::Null } else { Value::String(format!("0x{}", hex::encode(tx.to))) },
                "gasUsed": format!("0x{:x}", gas_used),
                "cumulativeGasUsed": format!("0x{:x}", cumulative_gas_used),
                "effectiveGasPrice": format!("0x{:x}", effective_gas_price),
                "contractAddress": contract_address,
                "logs": logs_json,
                "status": status,
                "logsBloom": format!("0x{}", "0".repeat(512)),
            }))
        } else {
            Ok(Value::Null)
        }
    }
}

/// Add the block's logs that match to `found`. `size` counts the bytes they take in
/// the reply, so a search stops at the reply limit instead of filling memory.
fn add_matching_logs(
    blockchain: &Blockchain,
    number: u64,
    hash: &Hash,
    wanted: &LogFilter,
    found: &mut Vec<Value>,
    size: &mut usize,
) -> Result<(), JsonRpcError> {
    /// About what a log takes in the reply without its data, which is sent as hex.
    const LOG_BYTES: usize = 650;
    for log in blockchain.block_logs(hash) {
        if !wanted.matches(&log.log) {
            continue;
        }
        *size += LOG_BYTES + 2 * log.log.data.len();
        if *size > RPC_MAX_RESPONSE_SIZE {
            return Err(rpc_error(
                -32000,
                "Too many logs for one reply: ask for fewer blocks, or filter by address or topic",
            ));
        }
        found.push(log_to_json(number, hash, &log));
    }
    Ok(())
}
