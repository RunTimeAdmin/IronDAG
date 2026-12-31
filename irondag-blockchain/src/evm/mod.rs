//! EVM (Ethereum Virtual Machine) integration
//!
//! Full EVM integration using SputnikVM (evm crate) for smart contract execution.
//!
//! This module provides EVM transaction execution, contract deployment,
//! and state management using the SputnikVM library.
//!
//! ## Architecture
//!
//! The EVM executor uses SputnikVM with proper storage exposure via ApplyBackend.

use crate::blockchain::Transaction;
use crate::types::{keccak256, Address, DEFAULT_CHAIN_ID};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::debug;

// SputnikVM imports for EVM execution with proper storage exposure
use evm::backend::{Apply, ApplyBackend, Backend, Basic, Log};
use primitive_types::{H160, H256, U256 as SputnikU256};

/// Local constant for chain ID (uses DEFAULT_CHAIN_ID as fallback)
const DEFAULT_CHAIN_ID_LOCAL: u64 = DEFAULT_CHAIN_ID;

/// EVM state manager
///
/// Manages EVM account state, contract storage, and execution environment.
#[derive(Clone)]
pub struct EvmState {
    /// Contract code storage (address -> bytecode)
    contracts: Arc<RwLock<HashMap<Address, Vec<u8>>>>,
    /// Account balances in EVM (separate from blockchain balances)
    balances: Arc<RwLock<HashMap<Address, u128>>>,
    /// Account nonces in EVM
    nonces: Arc<RwLock<HashMap<Address, u64>>>,
}

impl EvmState {
    /// Creates a new empty EVM state.
    pub fn new() -> Self {
        Self {
            contracts: Arc::new(RwLock::new(HashMap::new())),
            balances: Arc::new(RwLock::new(HashMap::new())),
            nonces: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns the account balance for the given address.
    pub fn get_balance(&self, address: Address) -> u128 {
        let balances = self.balances.read().unwrap_or_else(|e| e.into_inner());
        balances.get(&address).copied().unwrap_or_else(|| {
            debug!(
                "No balance found for {}, defaulting to 0",
                hex::encode(&address)
            );
            0
        })
    }

    /// Sets the account balance for the given address.
    pub fn set_balance(&self, address: Address, balance: u128) {
        let mut balances = self.balances.write().unwrap_or_else(|e| e.into_inner());
        balances.insert(address, balance);
    }

    /// Returns the account nonce for the given address.
    pub fn get_nonce(&self, address: Address) -> u64 {
        let nonces = self.nonces.read().unwrap_or_else(|e| e.into_inner());
        nonces.get(&address).copied().unwrap_or_else(|| {
            debug!(
                "No nonce found for {}, defaulting to 0",
                hex::encode(&address)
            );
            0
        })
    }

    /// Sets the account nonce for the given address.
    pub fn set_nonce(&self, address: Address, nonce: u64) {
        let mut nonces = self.nonces.write().unwrap_or_else(|e| e.into_inner());
        nonces.insert(address, nonce);
    }

    /// Stores contract bytecode at the given address.
    pub fn store_contract(&self, address: Address, code: Vec<u8>) {
        let mut contracts = self.contracts.write().unwrap_or_else(|e| e.into_inner());
        contracts.insert(address, code);
    }

    /// Removes the contract bytecode at the given address.
    pub fn remove_contract(&self, address: Address) {
        let mut contracts = self.contracts.write().unwrap_or_else(|e| e.into_inner());
        contracts.remove(&address);
    }

    /// Returns the contract bytecode for the given address.
    pub fn get_contract_code(&self, address: Address) -> Option<Vec<u8>> {
        let contracts = self.contracts.read().unwrap_or_else(|e| e.into_inner());
        contracts.get(&address).cloned()
    }

    /// Returns true if the address has associated contract code.
    pub fn is_contract(&self, address: Address) -> bool {
        let contracts = self.contracts.read().unwrap_or_else(|e| e.into_inner());
        contracts.contains_key(&address)
    }
}

/// State of the block that is executing, as the EVM sees it (design item D3a).
///
/// Reads return what earlier transactions in the same block wrote, then committed
/// state. Writes are buffered with the rest of the block and reach storage only if
/// the whole block commits.
pub trait BlockState {
    fn balance(&self, address: Address) -> u128;
    fn nonce(&self, address: Address) -> u64;
    /// Contract code written earlier in this block, if any.
    fn pending_code(&self, address: Address) -> Option<Vec<u8>>;
    /// Storage slot written earlier in this block, if any.
    fn pending_storage(&self, address: Address, key: &[u8; 32]) -> Option<[u8; 32]>;
    fn set_balance(&self, address: Address, balance: u128);
    fn set_nonce(&self, address: Address, nonce: u64);
    fn set_code(&self, address: Address, code: Vec<u8>);
    fn set_storage(&self, address: Address, key: [u8; 32], value: [u8; 32]);
    /// Zero every storage slot of `address`, committed or written earlier in the
    /// block: a CREATE target, or an account deleted by SELFDESTRUCT. Both have no
    /// slots from before the transaction (see `Eip6780State`), so this finds none.
    fn clear_storage(&self, address: Address);
}

/// Why a SputnikVM run did not succeed.
#[derive(Debug)]
pub struct SputnikFailure {
    pub message: String,
    gas_used: u64,
    /// What the contract returned, if it reverted.
    pub revert: Option<Vec<u8>>,
    /// True for a fault in the VM or backend. False when the transaction itself
    /// reverted or hit an execution error such as out of gas.
    fatal: bool,
}

impl SputnikFailure {
    /// A call refused before it ran.
    pub(crate) fn refused(message: String) -> Self {
        Self {
            message,
            gas_used: 0,
            revert: None,
            fatal: false,
        }
    }
}

// ============================================================================
// SPUTNIKVM BACKEND IMPLEMENTATION
// ============================================================================

/// Convert native Address to SputnikVM H160
fn native_to_sputnik_address(address: Address) -> H160 {
    H160::from(address.0)
}

/// Convert SputnikVM H160 to native Address
fn sputnik_to_native_address(address: H160) -> Address {
    let bytes: [u8; 20] = address.into();
    Address(bytes)
}

/// Convert H256 to 32-byte array
fn h256_to_bytes32(h: H256) -> [u8; 32] {
    let mut arr = [0u8; 32];
    arr.copy_from_slice(h.as_bytes());
    arr
}

/// Window of BLOCKHASH: the 256 numbers below the executing block's, as on Ethereum.
pub const BLOCKHASH_WINDOW: u64 = 256;

/// The block a transaction executes in, as the EVM sees it (L-2).
#[derive(Clone, Debug, Default)]
pub struct BlockEnv {
    /// NUMBER
    pub number: u64,
    /// TIMESTAMP
    pub timestamp: u64,
    /// COINBASE: the header's coinbase, which the fees are paid to.
    pub coinbase: Address,
    /// BASEFEE: the header's base fee per gas.
    pub base_fee_per_gas: u128,
    /// PREVRANDAO: keccak256("IronDAG-prevrandao" || selected parent hash). Miners can
    /// influence it, so it is not a source of secure randomness.
    pub prevrandao: [u8; 32],
    /// BLOCKHASH answers: the (number, hash) of each block on the executing block's
    /// selected-parent chain within `BLOCKHASH_WINDOW` numbers below `number`.
    /// A number with no block on that chain answers zero. Newest first, so the
    /// numbers strictly decrease (each block's number is its highest parent's plus
    /// one); `block_hash` binary-searches on that. Shared, since every transaction
    /// of a block gets a copy of the environment.
    pub block_hashes: Arc<Vec<(u64, [u8; 32])>>,
}

impl BlockEnv {
    /// An environment with only a number and a timestamp, for calls outside a block.
    pub fn at(number: u64, timestamp: u64) -> Self {
        Self {
            number,
            timestamp,
            ..Self::default()
        }
    }

    /// BLOCKHASH(n): zero unless n is in the window and the selected chain has it.
    pub fn block_hash(&self, n: u64) -> [u8; 32] {
        if n >= self.number || self.number - n > BLOCKHASH_WINDOW {
            return [0u8; 32];
        }
        // Newest first: an entry numbered above n sorts before it.
        self.block_hashes
            .binary_search_by(|(number, _)| n.cmp(number))
            .map_or([0u8; 32], |i| self.block_hashes[i].1)
    }
}

/// PREVRANDAO for a block whose selected parent is `selected_parent`.
pub fn prevrandao_for(selected_parent: &crate::types::Hash) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut hasher = Keccak256::new();
    hasher.update(b"IronDAG-prevrandao");
    hasher.update(selected_parent.0);
    hasher.finalize().into()
}

/// Block environment for SputnikVM execution
#[derive(Clone, Debug)]
pub struct SputnikVicinity {
    pub block: BlockEnv,
    pub block_gas_limit: u64,
    pub chain_id: u64,
    pub origin: Address,
    pub gas_price: u128,
}

/// SputnikVM backend that wraps EvmTransactionExecutor's state
///
/// Implements both Backend (read-only) and ApplyBackend (state mutation) traits.
/// The apply() method is the KEY - it receives storage changes as (H256, H256) pairs.
pub struct SputnikBackend<'a> {
    /// Reference to the executor for state access
    executor: &'a EvmTransactionExecutor,
    /// Block being executed. When set, all state reads and writes go through it.
    block: Option<&'a dyn BlockState>,
    /// Block environment
    vicinity: SputnikVicinity,
    /// EVM event logs captured from apply() — no longer discarded
    captured_logs: Arc<RwLock<Vec<EvmLog>>>,
}

impl<'a> SputnikBackend<'a> {
    /// Creates a new SputnikBackend wrapping the executor.
    pub fn new(executor: &'a EvmTransactionExecutor, vicinity: SputnikVicinity) -> Self {
        Self {
            executor,
            block: None,
            vicinity,
            captured_logs: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Creates a backend that reads and writes the state of an executing block.
    pub fn for_block(
        executor: &'a EvmTransactionExecutor,
        vicinity: SputnikVicinity,
        block: &'a dyn BlockState,
    ) -> Self {
        Self {
            block: Some(block),
            ..Self::new(executor, vicinity)
        }
    }

    fn balance_of(&self, address: Address) -> u128 {
        match self.block {
            Some(block) => block.balance(address),
            None => self.executor.get_account_balance(address),
        }
    }

    fn nonce_of(&self, address: Address) -> u64 {
        match self.block {
            Some(block) => block.nonce(address),
            None => self.executor.get_account_nonce(address),
        }
    }

    fn code_of(&self, address: Address) -> Option<Vec<u8>> {
        self.block
            .and_then(|block| block.pending_code(address))
            .or_else(|| self.executor.get_contract_code(address))
    }

    fn storage_of(&self, address: Address, key: &[u8; 32]) -> Option<Vec<u8>> {
        if let Some(value) = self
            .block
            .and_then(|block| block.pending_storage(address, key))
        {
            return Some(value.to_vec());
        }
        self.executor.get_contract_storage(address, key)
    }

    /// Take the captured EVM logs out of the backend, leaving it empty.
    pub fn take_logs(&self) -> Vec<EvmLog> {
        let mut logs = self
            .captured_logs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *logs)
    }
}

impl<'a> Backend for SputnikBackend<'a> {
    fn gas_price(&self) -> SputnikU256 {
        SputnikU256::from(self.vicinity.gas_price)
    }

    fn origin(&self) -> H160 {
        native_to_sputnik_address(self.vicinity.origin)
    }

    fn block_hash(&self, number: SputnikU256) -> H256 {
        if number > SputnikU256::from(u64::MAX) {
            return H256::zero();
        }
        H256::from(self.vicinity.block.block_hash(number.low_u64()))
    }

    fn block_number(&self) -> SputnikU256 {
        SputnikU256::from(self.vicinity.block.number)
    }

    fn block_coinbase(&self) -> H160 {
        native_to_sputnik_address(self.vicinity.block.coinbase)
    }

    fn block_timestamp(&self) -> SputnikU256 {
        SputnikU256::from(self.vicinity.block.timestamp)
    }

    fn block_difficulty(&self) -> SputnikU256 {
        SputnikU256::zero() // Post-merge, difficulty is 0
    }

    fn block_randomness(&self) -> Option<H256> {
        Some(H256::from(self.vicinity.block.prevrandao))
    }

    fn block_gas_limit(&self) -> SputnikU256 {
        SputnikU256::from(self.vicinity.block_gas_limit)
    }

    fn block_base_fee_per_gas(&self) -> SputnikU256 {
        SputnikU256::from(self.vicinity.block.base_fee_per_gas)
    }

    fn chain_id(&self) -> SputnikU256 {
        SputnikU256::from(self.vicinity.chain_id)
    }

    fn exists(&self, address: H160) -> bool {
        let native = sputnik_to_native_address(address);
        // Check if account has balance, nonce, or code
        // CRITICAL: For contracts, we MUST return true if code exists
        // Otherwise SputnikVM will skip code execution
        let (balance, nonce) = (self.balance_of(native), self.nonce_of(native));
        // Balance and nonce are cheap; the code lookup copies the whole bytecode,
        // so it runs only when they do not settle it. Contracts get nonce 1 when
        // created, so a deployed contract rarely needs it.
        if balance > 0 || nonce > 0 {
            return true;
        }
        self.code_of(native)
            .map(|c| !c.is_empty())
            .unwrap_or_else(|| {
                debug!(
                    "No contract code found for {}, defaulting to false",
                    hex::encode(&native)
                );
                false
            })
    }

    fn basic(&self, address: H160) -> Basic {
        let native = sputnik_to_native_address(address);
        // SEC-010: Read from StateStore first (primary), then EvmState cache
        let balance = self.balance_of(native);
        let nonce = self.nonce_of(native);

        Basic {
            balance: SputnikU256::from(balance),
            nonce: SputnikU256::from(nonce),
        }
    }

    fn code(&self, address: H160) -> Vec<u8> {
        let native = sputnik_to_native_address(address);
        self.code_of(native).unwrap_or_else(|| {
            debug!(
                "No contract code found for {}, defaulting to empty",
                hex::encode(&native)
            );
            Vec::new()
        })
    }

    fn storage(&self, address: H160, index: H256) -> H256 {
        let native_addr = sputnik_to_native_address(address);
        let key = h256_to_bytes32(index);

        if let Some(value) = self.storage_of(native_addr, &key) {
            if value.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&value);
                H256::from(arr)
            } else {
                H256::zero()
            }
        } else {
            H256::zero()
        }
    }

    fn original_storage(&self, address: H160, index: H256) -> Option<H256> {
        // Return the committed (pre-transaction) value for the storage slot.
        // Some(value) tells SputnikVM the original value is known, enabling
        // accurate gas metering for SSTORE (EIP-2200 / EIP-2929).
        // None means the slot was never written, i.e. the original value is zero.
        let native_addr = sputnik_to_native_address(address);
        let key = h256_to_bytes32(index);

        if let Some(value) = self.storage_of(native_addr, &key) {
            if value.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&value);
                return Some(H256::from(arr));
            }
        }
        // Return None to indicate the slot is empty (zero)
        None
    }
}

impl<'a> ApplyBackend for SputnikBackend<'a> {
    fn apply<A, I, L>(&mut self, values: A, logs: L, _delete_empty: bool)
    where
        A: IntoIterator<Item = Apply<I>>,
        I: IntoIterator<Item = (H256, H256)>,
        L: IntoIterator<Item = Log>,
    {
        tracing::debug!(target: "evm::sputnik", "ApplyBackend::apply() called - persisting state changes");

        // Capture EVM logs instead of discarding them
        {
            let mut captured = self
                .captured_logs
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for log in logs {
                let topics: Vec<[u8; 32]> = log
                    .topics
                    .into_iter()
                    .map(|t| {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(t.as_bytes());
                        arr
                    })
                    .collect();
                captured.push(EvmLog {
                    address: sputnik_to_native_address(log.address),
                    topics,
                    data: log.data,
                });
            }
        }

        // D3a: inside a block, buffer the changes with the rest of the block.
        // They are committed (or dropped) together with it.
        if let Some(block) = self.block {
            for apply in values {
                match apply {
                    Apply::Modify {
                        address,
                        basic,
                        code,
                        storage,
                        reset_storage,
                    } => {
                        let native_addr = sputnik_to_native_address(address);
                        // A CREATE target. It has no stored slots (EIP-7610 holds
                        // by construction, see `Eip6780State`); clear any anyway.
                        if reset_storage {
                            block.clear_storage(native_addr);
                        }
                        let balance = basic.balance.as_u128();
                        if balance != block.balance(native_addr) {
                            block.set_balance(native_addr, balance);
                        }
                        let nonce = basic.nonce.as_u64();
                        if nonce != block.nonce(native_addr) {
                            block.set_nonce(native_addr, nonce);
                        }
                        if let Some(code_bytes) = code {
                            if !code_bytes.is_empty() {
                                block.set_code(native_addr, code_bytes);
                            }
                        }
                        for (key, value) in storage {
                            block.set_storage(
                                native_addr,
                                h256_to_bytes32(key),
                                h256_to_bytes32(value),
                            );
                        }
                    }
                    Apply::Delete { address } => {
                        // SELFDESTRUCT of an account created in this transaction
                        // (EIP-6780): the whole account goes. Its slots were all
                        // written in this transaction and are not in `apply`.
                        let native_addr = sputnik_to_native_address(address);
                        block.set_balance(native_addr, 0);
                        block.set_nonce(native_addr, 0);
                        block.set_code(native_addr, Vec::new());
                        block.clear_storage(native_addr);
                    }
                }
            }
            return;
        }

        // Outside a block (direct executor use): write straight to the database.
        // C8: Collect all persistent writes into a single atomic batch.
        // If the node crashes mid-block, either all changes land or none do -
        // no partial state is possible.
        let mut batch: Option<crate::storage::Batch> =
            self.executor.database.as_ref().map(|db| db.begin_batch());

        for apply in values {
            match apply {
                Apply::Modify {
                    address,
                    basic,
                    code,
                    storage,
                    reset_storage,
                } => {
                    let native_addr = sputnik_to_native_address(address);
                    if reset_storage {
                        if let (Some(db), Some(b)) = (&self.executor.database, &mut batch) {
                            for key in db.contract_storage_keys(&native_addr) {
                                b.remove_storage(&native_addr, &key);
                            }
                        }
                    }

                    // Update balance (in-memory cache AND collect into batch)
                    let balance = basic.balance.as_u128();
                    if balance > 0 || self.executor.state.get_balance(native_addr) > 0 {
                        self.executor.state.set_balance(native_addr, balance);
                        // SEC-010 / C8: Queue balance write in atomic batch
                        if let Some(ref mut b) = batch {
                            b.put_balance(&native_addr, balance);
                        }
                        tracing::debug!(target: "evm::sputnik",
                            address = %hex::encode(&native_addr.0[0..8]),
                            balance = %balance,
                            "Updated balance");
                    }

                    // Update nonce (in-memory cache AND collect into batch)
                    let nonce = basic.nonce.as_u64();
                    if nonce > 0 || self.executor.state.get_nonce(native_addr) > 0 {
                        self.executor.state.set_nonce(native_addr, nonce);
                        // SEC-010 / C8: Queue nonce write in atomic batch
                        if let Some(ref mut b) = batch {
                            b.put_nonce(&native_addr, nonce);
                        }
                    }

                    // Store contract code if changed (in-memory AND batch)
                    if let Some(code_bytes) = code {
                        if !code_bytes.is_empty() {
                            self.executor
                                .state
                                .store_contract(native_addr, code_bytes.clone());
                            let code_len = code_bytes.len();
                            // C8: Queue code write in atomic batch
                            if let Some(ref mut b) = batch {
                                b.put_contract_code(&native_addr, &code_bytes);
                            }
                            tracing::debug!(target: "evm::sputnik",
                                address = %hex::encode(&native_addr.0[0..8]),
                                code_len = code_len,
                                "Stored contract code");
                        }
                    }

                    // Persist storage changes (collect into batch instead of individual writes)
                    for (key, value) in storage {
                        let key_bytes = h256_to_bytes32(key);
                        let value_bytes = h256_to_bytes32(value);

                        tracing::trace!(target: "evm::sputnik",
                            address = %hex::encode(&native_addr.0[0..8]),
                            slot = %hex::encode(&key_bytes[0..4]),
                            value = %hex::encode(&value_bytes[0..4]),
                            "Storage change from apply()");

                        // C8: Queue storage write in atomic batch. A zero slot is
                        // removed, not stored.
                        if let Some(ref mut b) = batch {
                            if value_bytes == [0u8; 32] {
                                b.remove_storage(&native_addr, &key_bytes);
                            } else {
                                b.put_storage(&native_addr, &key_bytes, &value_bytes);
                            }
                        }
                    }

                    tracing::debug!(target: "evm::sputnik",
                        address = %hex::encode(&native_addr.0[0..8]),
                        "Applied storage changes via ApplyBackend");
                }
                Apply::Delete { address } => {
                    let native_addr = sputnik_to_native_address(address);
                    tracing::debug!(target: "evm::sputnik",
                        address = %hex::encode(&native_addr.0[0..8]),
                        "Deleting account");
                    // Account created in this transaction (EIP-6780): zero out
                    // in-memory state, code included
                    self.executor.state.set_balance(native_addr, 0);
                    self.executor.state.set_nonce(native_addr, 0);
                    self.executor.state.remove_contract(native_addr);
                    // C8: Queue zeroed balance + nonce, and the code and storage
                    // removals, in the atomic batch
                    if let Some(ref mut b) = batch {
                        b.put_balance(&native_addr, 0);
                        b.put_nonce(&native_addr, 0);
                        b.remove_contract_code(&native_addr);
                        if let Some(db) = &self.executor.database {
                            for key in db.contract_storage_keys(&native_addr) {
                                b.remove_storage(&native_addr, &key);
                            }
                        }
                    }
                }
            }
        }

        // C8: Commit all queued writes atomically - all-or-nothing
        if let Some(b) = batch {
            if let Some(ref db) = self.executor.database {
                if let Err(err) = db.commit_batch(b) {
                    tracing::error!(target: "evm::sputnik",
                        error = %err,
                        "Atomic batch commit failed - state may be inconsistent");
                } else {
                    tracing::debug!(target: "evm::sputnik", "Atomic batch committed successfully");
                }
            }
        }
    }
}

/// SputnikVM's stack state with SELFDESTRUCT as in EIP-6780 (Cancun). SputnikVM
/// 0.41 has no Cancun config, so this wraps its Shanghai `MemoryStackState`.
///
/// SELFDESTRUCT still sends the whole balance to the target. It deletes the
/// account only if the account was created in the same transaction; otherwise
/// code, storage and nonce stay, and a contract that names itself as the target
/// keeps its balance instead of burning it. Under Shanghai rules every
/// SELFDESTRUCT cleared all of the contract's storage at a fixed gas cost, so a
/// contract with many slots could stall every node (H-1). Now only accounts whose
/// slots were all written, and paid for, in the same transaction can be deleted.
///
/// EIP-7610 (a CREATE onto an account that has storage fails) needs no check
/// here: genesis allocates no code or storage, storage is only written by an
/// account's own code, and a created account gets nonce 1. So an account with
/// storage always has nonce 1 or more until it is deleted, which removes the
/// storage too, and SputnikVM already refuses a CREATE onto a nonzero nonce.
struct Eip6780State<'backend, 'config, B> {
    inner: evm::executor::stack::MemoryStackState<'backend, 'config, B>,
    /// Accounts created in this transaction: SputnikVM resets a CREATE target's
    /// storage just before running its init code. An entry is not removed when
    /// that CREATE reverts; it does not need to be, since the address then has no
    /// code and can only run SELFDESTRUCT after a later CREATE puts it back here.
    created: std::collections::HashSet<H160>,
}

impl<'backend, 'config, B: Backend> Eip6780State<'backend, 'config, B> {
    fn new(
        metadata: evm::executor::stack::StackSubstateMetadata<'config>,
        backend: &'backend mut B,
    ) -> Self {
        Self {
            inner: evm::executor::stack::MemoryStackState::new(metadata, backend),
            created: std::collections::HashSet::new(),
        }
    }
}

impl<B: Backend> Backend for Eip6780State<'_, '_, B> {
    fn gas_price(&self) -> SputnikU256 {
        self.inner.gas_price()
    }
    fn origin(&self) -> H160 {
        self.inner.origin()
    }
    fn block_hash(&self, number: SputnikU256) -> H256 {
        self.inner.block_hash(number)
    }
    fn block_number(&self) -> SputnikU256 {
        self.inner.block_number()
    }
    fn block_coinbase(&self) -> H160 {
        self.inner.block_coinbase()
    }
    fn block_timestamp(&self) -> SputnikU256 {
        self.inner.block_timestamp()
    }
    fn block_difficulty(&self) -> SputnikU256 {
        self.inner.block_difficulty()
    }
    fn block_randomness(&self) -> Option<H256> {
        self.inner.block_randomness()
    }
    fn block_gas_limit(&self) -> SputnikU256 {
        self.inner.block_gas_limit()
    }
    fn block_base_fee_per_gas(&self) -> SputnikU256 {
        self.inner.block_base_fee_per_gas()
    }
    fn chain_id(&self) -> SputnikU256 {
        self.inner.chain_id()
    }
    fn exists(&self, address: H160) -> bool {
        self.inner.exists(address)
    }
    fn basic(&self, address: H160) -> Basic {
        self.inner.basic(address)
    }
    fn code(&self, address: H160) -> Vec<u8> {
        self.inner.code(address)
    }
    fn storage(&self, address: H160, index: H256) -> H256 {
        self.inner.storage(address, index)
    }
    fn original_storage(&self, address: H160, index: H256) -> Option<H256> {
        self.inner.original_storage(address, index)
    }
}

impl<'config, B: Backend> evm::executor::stack::StackState<'config>
    for Eip6780State<'_, 'config, B>
{
    fn metadata(&self) -> &evm::executor::stack::StackSubstateMetadata<'config> {
        self.inner.metadata()
    }
    fn metadata_mut(&mut self) -> &mut evm::executor::stack::StackSubstateMetadata<'config> {
        self.inner.metadata_mut()
    }
    fn enter(&mut self, gas_limit: u64, is_static: bool) {
        self.inner.enter(gas_limit, is_static)
    }
    fn exit_commit(&mut self) -> Result<(), evm::ExitError> {
        self.inner.exit_commit()
    }
    fn exit_revert(&mut self) -> Result<(), evm::ExitError> {
        self.inner.exit_revert()
    }
    fn exit_discard(&mut self) -> Result<(), evm::ExitError> {
        self.inner.exit_discard()
    }
    fn is_empty(&self, address: H160) -> bool {
        self.inner.is_empty(address)
    }
    fn deleted(&self, address: H160) -> bool {
        self.inner.deleted(address)
    }
    fn is_cold(&self, address: H160) -> bool {
        self.inner.is_cold(address)
    }
    fn is_storage_cold(&self, address: H160, key: H256) -> bool {
        self.inner.is_storage_cold(address, key)
    }
    fn inc_nonce(&mut self, address: H160) -> Result<(), evm::ExitError> {
        self.inner.inc_nonce(address)
    }
    fn set_storage(&mut self, address: H160, key: H256, value: H256) {
        self.inner.set_storage(address, key, value)
    }
    /// Called only by CREATE, on its target, after the collision checks.
    fn reset_storage(&mut self, address: H160) {
        self.created.insert(address);
        self.inner.reset_storage(address)
    }
    fn log(&mut self, address: H160, topics: Vec<H256>, data: Vec<u8>) {
        self.inner.log(address, topics, data)
    }
    /// Called only by SELFDESTRUCT. EIP-6780: delete only an account created in
    /// this transaction.
    fn set_deleted(&mut self, address: H160) {
        if self.created.contains(&address) {
            self.inner.set_deleted(address)
        }
    }
    fn set_code(&mut self, address: H160, code: Vec<u8>) {
        self.inner.set_code(address, code)
    }
    fn transfer(&mut self, transfer: evm::Transfer) -> Result<(), evm::ExitError> {
        self.inner.transfer(transfer)
    }
    /// Called only by SELFDESTRUCT, after the balance went to the target. It
    /// matters only when the target is the contract itself: EIP-6780 burns that
    /// balance only for an account created in this transaction.
    fn reset_balance(&mut self, address: H160) {
        if self.created.contains(&address) {
            self.inner.reset_balance(address)
        }
    }
    fn touch(&mut self, address: H160) {
        self.inner.touch(address)
    }
}

/// EVM transaction executor
///
/// Production-grade EVM execution engine using SputnikVM. A clone shares the
/// database and the in-memory state, so a read-only call can run on a clone
/// outside the chain lock.
#[derive(Clone)]
pub struct EvmTransactionExecutor {
    state: EvmState,
    database: Option<Arc<crate::storage::Database>>,
}

impl EvmTransactionExecutor {
    /// Creates a new EVM transaction executor without persistent storage.
    pub fn new() -> Self {
        Self {
            state: EvmState::new(),
            database: None,
        }
    }

    /// Creates an executor with database for persistent storage.
    pub fn with_database(database: Arc<crate::storage::Database>) -> Self {
        Self {
            state: EvmState::new(),
            database: Some(database),
        }
    }

    /// Execute a transaction using SputnikVM (evm crate)
    ///
    /// This is the PRIMARY execution engine with proper storage exposure
    /// via the ApplyBackend::apply() method.
    fn execute_sputnik(
        &self,
        tx: &Transaction,
        env: &BlockEnv,
        commit: bool,
        block: Option<&dyn BlockState>,
    ) -> Result<ExecutionResult, SputnikFailure> {
        use evm::executor::stack::{StackExecutor, StackState, StackSubstateMetadata};
        use evm::Config;

        tracing::debug!(target: "evm::sputnik",
            from = %hex::encode(&tx.from.0[0..8]),
            to = %hex::encode(&tx.to.0[0..8]),
            data_len = tx.data.len(),
            gas_limit = tx.gas_limit,
            "Starting SputnikVM execution");

        // GASPRICE is what the sender pays per unit of gas (L-5).
        let vicinity = SputnikVicinity {
            block: env.clone(),
            block_gas_limit: crate::blockchain::MAX_BLOCK_GAS, // GASLIMIT opcode: the block's limit
            chain_id: tx.chain_id.unwrap_or(DEFAULT_CHAIN_ID_LOCAL),
            origin: tx.from,
            gas_price: crate::mining::effective_gas_price(tx, env.base_fee_per_gas),
        };

        // Create the backend
        let mut backend = match block {
            Some(block) => SputnikBackend::for_block(self, vicinity, block),
            None => SputnikBackend::new(self, vicinity),
        };
        // SEC-008: the sender's nonce before execution derives the CREATE address
        let sender_nonce = backend.nonce_of(tx.from);

        // Configure for Shanghai fork (supports PUSH0 opcode from EIP-3855)
        // Verified: SputnikVM 0.41 handles PUSH0 (EIP-3855) correctly.
        // See test_push0_opcode_shanghai in tests/evm_integration.rs for regression guard.
        let config = Config::shanghai();

        // Create substate metadata with gas limit
        let metadata = StackSubstateMetadata::new(tx.gas_limit, &config);

        // Memory stack state, with SELFDESTRUCT as in EIP-6780
        let state = Eip6780State::new(metadata, &mut backend);

        // Ethereum precompiles 0x01-0x09 (H-3); before this the set was empty.
        let precompiles = precompiles::IronDagPrecompiles;
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompiles);

        // Execute based on transaction type
        let (exit_reason, output) = if tx.to == Address::zero() && !tx.data.is_empty() {
            // Contract deployment
            tracing::debug!(target: "evm::sputnik", "Contract deployment (CREATE)");

            executor.transact_create(
                native_to_sputnik_address(tx.from),
                SputnikU256::from(tx.value),
                tx.data.clone(),
                tx.gas_limit,
                Vec::new(), // access list
            )
        } else {
            // Contract call
            tracing::debug!(target: "evm::sputnik",
                contract = %hex::encode(&tx.to.0[0..8]),
                "Contract call");
            executor.transact_call(
                native_to_sputnik_address(tx.from),
                native_to_sputnik_address(tx.to),
                SputnikU256::from(tx.value),
                tx.data.clone(),
                tx.gas_limit,
                Vec::new(), // access list
            )
        };

        // Handle execution result
        use evm::ExitReason;

        // Gas used after the refund, capped at a fifth of the gas used (EIP-3529), as
        // Ethereum's receipts report it and the sender pays for it.
        let used_gas = executor.used_gas();
        let gas_before_refund = executor.state().metadata().gasometer().total_used_gas();

        tracing::debug!(target: "evm::sputnik",
            exit_reason = ?exit_reason,
            gas_used = used_gas,
            "Execution completed");

        match exit_reason {
            ExitReason::Succeed(success_reason) => {
                tracing::debug!(target: "evm::sputnik",
                    success = ?success_reason,
                    gas_used = used_gas,
                    output_len = output.len(),
                    "Execution succeeded");

                // Get created address for contract deployment
                let output_bytes = if tx.to == Address::zero() && !tx.data.is_empty() {
                    // For CREATE, output is the deployed contract address
                    // SEC-008: Use sender's nonce from EVM state, not tx.nonce
                    let contract_addr = self.generate_contract_address(tx.from, sender_nonce);
                    tracing::debug!(target: "evm::sputnik",
                        contract_address = %hex::encode(&contract_addr.0[0..8]),
                        "Contract created");
                    contract_addr.as_ref().to_vec()
                } else {
                    output.clone()
                };

                // Apply state changes if commit is true
                let evm_logs = if commit {
                    let state = executor.into_state();
                    let (values, logs) = state.inner.deconstruct();

                    // Apply changes to the backend (THIS persists storage AND captures logs)
                    backend.apply(values, logs, true);

                    tracing::debug!(target: "evm::sputnik", "State changes committed");
                    backend.take_logs()
                } else {
                    vec![]
                };

                Ok(ExecutionResult {
                    success: true,
                    gas_used: used_gas,
                    gas_before_refund,
                    output: output_bytes,
                    logs: evm_logs,
                })
            }
            ExitReason::Revert(revert_reason) => {
                // The sender's failure, not the node's, and the contract picks how much
                // it returns: no line at the usual level, and only the length here.
                tracing::debug!(target: "evm::sputnik",
                    revert = ?revert_reason,
                    gas_used = used_gas,
                    output_len = output.len(),
                    "Execution reverted");

                Err(SputnikFailure {
                    message: format!(
                        "SputnikVM reverted ({:?}, gas {}): 0x{}",
                        revert_reason,
                        used_gas,
                        hex::encode(&output)
                    ),
                    gas_used: used_gas,
                    revert: Some(output),
                    fatal: false,
                })
            }
            ExitReason::Fatal(fatal_reason) => {
                tracing::error!(target: "evm::sputnik",
                    fatal = ?fatal_reason,
                    "Fatal execution error");

                Err(SputnikFailure {
                    message: format!("SputnikVM fatal error: {:?}", fatal_reason),
                    gas_used: used_gas,
                    revert: None,
                    fatal: true,
                })
            }
            ExitReason::Error(error_reason) => {
                // Out of gas and the like: also the sender's failure.
                tracing::debug!(target: "evm::sputnik",
                    error = ?error_reason,
                    "Execution error");

                Err(SputnikFailure {
                    message: format!("SputnikVM error: {:?}", error_reason),
                    gas_used: used_gas,
                    revert: None,
                    fatal: false,
                })
            }
        }
    }

    /// Executes a transaction in the EVM using SputnikVM.
    /// It writes straight to storage, past the block overlay, so only tests may use
    /// it. Never compiled into the node.
    #[cfg(any(test, feature = "test-support"))]
    pub fn execute_transaction(
        &self,
        tx: &Transaction,
        block_number: u64,
        block_timestamp: u64,
    ) -> Result<ExecutionResult, String> {
        // Contract deployment (to = zero address)
        if tx.to == Address::zero() && !tx.data.is_empty() {
            return self.execute_deployment(tx, block_number, block_timestamp);
        }

        // Contract call with data
        if !tx.data.is_empty() {
            let code = self.get_contract_code(tx.to).unwrap_or_else(|| {
                debug!(
                    "No contract code found for {}, defaulting to empty",
                    hex::encode(tx.to)
                );
                Vec::new()
            });
            if code.is_empty() {
                return Err(format!(
                    "No contract code found at address 0x{}",
                    hex::encode(tx.to)
                ));
            }

            // Use SputnikVM execution
            tracing::debug!(target: "evm", "Using SputnikVM for execution");
            return self
                .execute_sputnik(tx, &BlockEnv::at(block_number, block_timestamp), true, None)
                .map_err(|failure| failure.message);
        }

        // Simple transfer (no data, non-zero value)
        if tx.value > 0 {
            // TODO: Implement native transfer logic
            return Ok(ExecutionResult {
                success: true,
                gas_used: 21000,
                gas_before_refund: 21000,
                output: vec![],
                logs: vec![],
            });
        }

        Err("Not an EVM transaction".to_string())
    }

    /// Execute contract deployment
    #[cfg(any(test, feature = "test-support"))]
    fn execute_deployment(
        &self,
        tx: &Transaction,
        block_number: u64,
        block_timestamp: u64,
    ) -> Result<ExecutionResult, String> {
        // Use SputnikVM for deployment (proper storage exposure)
        tracing::debug!(target: "evm", "Using SputnikVM for deployment");
        match self
            .execute_sputnik(tx, &BlockEnv::at(block_number, block_timestamp), true, None)
            .map_err(|failure| failure.message)
        {
            Ok(result) => {
                tracing::debug!(target: "evm::sputnik", "SputnikVM deployment succeeded");
                return Ok(result);
            }
            Err(err) => {
                tracing::warn!(target: "evm",
                    error = %err,
                    "SputnikVM deployment failed");
                return Err(err);
            }
        }
    }

    /// Executes a read-only contract call (eth_call style) without committing state,
    /// as if in a block with environment `env`. `fork5`: that block is under Fork 5
    /// rules, where a call to an address without code runs as in a block
    /// (`execute_in_block`): a plain account returns nothing, a precompile its
    /// output. Before them such a call is an `Err`, as the block would skip it.
    pub fn execute_readonly(
        &self,
        tx: &Transaction,
        env: &BlockEnv,
        fork5: bool,
    ) -> Result<ExecutionResult, SputnikFailure> {
        if tx.data.is_empty() && !fork5 {
            return Err(SputnikFailure::refused("Not an EVM call".to_string()));
        }
        if !fork5 && tx.to != Address::zero() {
            let code = self.get_contract_code(tx.to).unwrap_or_else(|| {
                debug!(
                    "No contract code found for {}, defaulting to empty",
                    hex::encode(tx.to)
                );
                Vec::new()
            });
            if code.is_empty() {
                return Err(SputnikFailure::refused(format!(
                    "No contract code found at address 0x{}",
                    hex::encode(tx.to)
                )));
            }
        }
        self.execute_sputnik(tx, env, false, None)
    }

    /// Executes a contract deployment or call as part of a block (design item D3a).
    ///
    /// All state is read from and written to `block`, never to the database directly.
    /// A revert, or an execution error such as out of gas, returns `Ok` with
    /// `success == false` and writes nothing: the caller charges the fee and records
    /// a failed receipt. `Err` means the block skips this transaction.
    ///
    /// `fork5`: the block is under Fork 5 rules (EVM-7). Before them, a call to an
    /// address without code (a plain account or a precompile) is an `Err`.
    pub fn execute_in_block(
        &self,
        tx: &Transaction,
        env: &BlockEnv,
        block: &dyn BlockState,
        fork5: bool,
    ) -> Result<ExecutionResult, String> {
        if !fork5 && tx.to != Address::zero() {
            let has_code = block
                .pending_code(tx.to)
                .or_else(|| self.get_contract_code(tx.to))
                .is_some_and(|code| !code.is_empty());
            if !has_code {
                return Err(format!(
                    "No contract code found at address 0x{}",
                    hex::encode(tx.to)
                ));
            }
        }
        match self.execute_sputnik(tx, env, true, Some(block)) {
            Ok(result) => Ok(result),
            Err(failure) if !failure.fatal => Ok(ExecutionResult {
                success: false,
                gas_used: failure.gas_used,
                gas_before_refund: failure.gas_used,
                output: Vec::new(),
                logs: Vec::new(),
            }),
            Err(failure) => Err(failure.message),
        }
    }

    /// Generates a contract address from sender and nonce (Ethereum CREATE opcode).
    pub fn generate_contract_address(&self, sender: Address, nonce: u64) -> Address {
        use alloy_rlp::{BufMut, BytesMut, Encodable};

        // Ethereum-style address derivation: keccak256(rlp([sender, nonce]))[12..]
        // We need to encode as an RLP list, not just concatenated items.

        // First, encode each item to get their lengths
        let mut sender_buf = BytesMut::new();
        sender.as_ref().encode(&mut sender_buf);
        let sender_encoded = sender_buf.freeze();

        let mut nonce_buf = BytesMut::new();
        nonce.encode(&mut nonce_buf);
        let nonce_encoded = nonce_buf.freeze();

        // Calculate total payload length (sender encoding + nonce encoding)
        let payload_len = sender_encoded.len() + nonce_encoded.len();

        // Create the list: list prefix + payload
        let mut buf = BytesMut::new();

        // Write RLP list prefix
        if payload_len < 56 {
            // Short list: 0xc0 + length
            buf.put_u8(0xc0 + payload_len as u8);
        } else {
            // Long list: 0xf7 + length of length + length
            let len_bytes = payload_len.to_be_bytes();
            let leading_zeros = len_bytes.iter().take_while(|&&b| b == 0).count();
            let significant_bytes = &len_bytes[leading_zeros..];

            buf.put_u8(0xf7 + significant_bytes.len() as u8);
            buf.put_slice(significant_bytes);
        }

        // Append the encoded items
        buf.put_slice(&sender_encoded);
        buf.put_slice(&nonce_encoded);

        let hash = keccak256(&buf[..]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash.as_ref()[12..32]);
        Address(addr)
    }

    /// Deploys a contract to the EVM.
    /// It writes straight to storage, past the block overlay, so only tests may use
    /// it. Never compiled into the node.
    #[cfg(any(test, feature = "test-support"))]
    pub fn deploy_contract(
        &self,
        from: Address,
        code: Vec<u8>,
        value: u128,
        gas_limit: u64,
        nonce: u64,
        block_number: u64,
        block_timestamp: u64,
    ) -> Result<(Address, ExecutionResult), String> {
        // Create deployment transaction
        let tx = Transaction::with_data(
            from,
            Address::zero(), // Zero address for deployment
            value,
            0, // Fee will be calculated
            nonce,
            code,
            gas_limit,
        );

        // Execute deployment
        let result = self.execute_transaction(&tx, block_number, block_timestamp)?;

        // Extract contract address from output (first 20 bytes)
        let contract_address = if result.output.len() >= 20 {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&result.output[..20]);
            Address(addr)
        } else {
            // Generate from transaction
            self.generate_contract_address(from, nonce)
        };

        Ok((contract_address, result))
    }

    /// Calls a contract with the given data.
    /// It writes straight to storage, past the block overlay, so only tests may use
    /// it. Never compiled into the node.
    #[cfg(any(test, feature = "test-support"))]
    pub fn call_contract(
        &self,
        from: Address,
        to: Address,
        data: Vec<u8>,
        value: u128,
        gas_limit: u64,
        block_number: u64,
        block_timestamp: u64,
    ) -> Result<ExecutionResult, String> {
        // Create call transaction
        let tx = Transaction::with_data(
            from, to, value, 0, // Fee will be calculated
            0, // Nonce will be handled by caller
            data, gas_limit,
        );

        // Execute call
        self.execute_transaction(&tx, block_number, block_timestamp)
    }

    /// Returns the contract code, checking database first then memory.
    pub fn get_contract_code(&self, address: Address) -> Option<Vec<u8>> {
        // Try database first (persistent storage)
        if let Some(ref db) = self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            if let Ok(Some(code)) = state_store.get_contract_code(&address) {
                return Some(code);
            }
        }

        // Fall back to memory state
        self.state.get_contract_code(address)
    }

    /// Returns the account nonce, checking database first then memory.
    pub fn get_account_nonce(&self, address: Address) -> u64 {
        if let Some(ref db) = self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            if let Ok(Some(nonce)) = state_store.get_nonce(&address) {
                return nonce;
            }
        }

        self.state.get_nonce(address)
    }

    /// Returns the account balance, checking database first then memory.
    pub fn get_account_balance(&self, address: Address) -> u128 {
        if let Some(ref db) = self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            if let Ok(Some(balance)) = state_store.get_balance(&address) {
                return balance;
            }
        }

        self.state.get_balance(address)
    }

    /// The database's state write count (`Database::state_writes`), 0 without a
    /// database.
    pub fn state_writes(&self) -> u64 {
        self.database.as_ref().map_or(0, |db| db.state_writes())
    }

    /// Returns a reference to the in-memory EVM state.
    pub fn state(&self) -> &EvmState {
        &self.state
    }

    /// Executes a raw SputnikVM call for testing/debugging purposes.
    /// With `commit` it writes straight to storage, past the block overlay, so only
    /// tests may use it. Never compiled into the node.
    #[cfg(any(test, feature = "test-support"))]
    pub fn execute_sputnik_raw(
        &self,
        caller: Address,
        target: Address,
        data: Vec<u8>,
        gas_limit: u64,
        block_number: u64,
        block_timestamp: u64,
        commit: bool,
    ) -> Result<ExecutionResult, String> {
        // Create a transaction-like struct for execution
        let tx = Transaction::with_data(
            caller, target, 0, // value
            0, // fee
            0, // nonce
            data, gas_limit,
        );
        self.execute_sputnik(
            &tx,
            &BlockEnv::at(block_number, block_timestamp),
            commit,
            None,
        )
        .map_err(|failure| failure.message)
    }

    /// Returns the contract storage value for the given key.
    pub fn get_contract_storage(&self, address: Address, key: &[u8]) -> Option<Vec<u8>> {
        // Try database first (persistent storage)
        if let Some(ref db) = self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            if let Ok(Some(value)) = state_store.get_contract_storage(&address, key) {
                return Some(value);
            }
        }

        // Fall back to memory state (currently not implemented)
        None
    }
}

/// An EVM event log entry, capturing the contract address, indexed topics, and data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvmLog {
    /// Address of the contract that emitted the log.
    pub address: Address,
    /// List of indexed topics (up to 4, each 32 bytes). Topic 0 is typically the event signature hash.
    pub topics: Vec<[u8; 32]>,
    /// Non-indexed log data (ABI-encoded).
    pub data: Vec<u8>,
}

/// Execution result from EVM
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    /// Whether execution was successful
    pub success: bool,
    /// Gas the sender pays for: what the run used, less its refund
    pub gas_used: u64,
    /// Gas the run used. The refund comes when it ends, so a gas limit has to cover this.
    pub gas_before_refund: u64,
    /// Output data (return value or contract address)
    pub output: Vec<u8>,
    /// EVM event logs emitted during execution
    pub logs: Vec<EvmLog>,
}

// Parallel EVM module

// Ethereum precompiled contracts 0x01-0x09
pub mod precompiles;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Database;
    use tempfile::TempDir;

    /// BLOCKHASH(n) is the selected-chain block numbered n, for the 256 numbers
    /// below the executing block's; zero for a number with no block on the chain,
    /// the block's own number or later, and anything older than the window.
    /// eth_call follows the next block's rules: before Fork 5 a call to an address
    /// without code is refused, as the block would skip it; under Fork 5 a plain
    /// account returns nothing and a precompile its output.
    #[test]
    fn test_readonly_call_without_code_follows_fork5() {
        let executor = EvmTransactionExecutor::new();
        let env = BlockEnv::at(1, 0);
        let call = |to: Address, data: Vec<u8>| {
            Transaction::with_data(Address([1; 20]), to, 0, 0, 0, data, 100_000)
        };
        let plain = Address([0x77; 20]);
        let mut identity = [0u8; 20];
        identity[19] = 4;
        let identity = Address(identity);

        assert!(executor
            .execute_readonly(&call(plain, vec![1, 0]), &env, false)
            .is_err());
        assert!(executor
            .execute_readonly(&call(plain, vec![]), &env, false)
            .is_err());
        assert!(executor
            .execute_readonly(&call(identity, vec![9]), &env, false)
            .is_err());

        for data in [vec![1, 0], vec![]] {
            let result = executor
                .execute_readonly(&call(plain, data), &env, true)
                .unwrap();
            assert!(result.success);
            assert!(result.output.is_empty());
        }
        let result = executor
            .execute_readonly(&call(identity, vec![9, 8]), &env, true)
            .unwrap();
        assert!(result.success);
        assert_eq!(result.output, vec![9, 8]);
    }

    /// A call that reverts or runs out of gas is the sender's failure, so a node
    /// logs nothing about it at its usual level, and never the bytes the contract
    /// returned: the sender picks how many there are.
    #[test]
    fn a_failed_call_is_not_an_error_in_the_nodes_log() {
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logged = |level: tracing::Level| {
            let log = Log::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(level)
                .with_writer(move || writer.clone())
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                let executor = EvmTransactionExecutor::new();
                let contract = Address([7; 20]);
                // REVERT with 100,000 bytes of memory; INVALID; an endless loop.
                for (code, reverts) in [("620186a05ffd", true), ("fe", false), ("5b5f56", false)] {
                    let code = hex::decode(code).unwrap();
                    executor.state().store_contract(contract, code);
                    let call = Transaction::with_data(
                        Address([1; 20]),
                        contract,
                        0,
                        0,
                        0,
                        vec![1],
                        200_000,
                    );
                    let failure = executor
                        .execute_readonly(&call, &BlockEnv::at(1, 0), true)
                        .unwrap_err();
                    assert_eq!(
                        failure.revert.map(|output| output.len()),
                        reverts.then_some(100_000)
                    );
                }
                tracing::info!("done");
            });
            let bytes = log.0.lock().unwrap().clone();
            String::from_utf8(bytes).unwrap()
        };

        let usual = logged(tracing::Level::INFO);
        assert_eq!(usual.lines().count(), 1, "{:.500}", usual);
        assert!(usual.contains("done"));

        let debug = logged(tracing::Level::DEBUG);
        assert!(debug.contains("Execution reverted") && debug.contains("Execution error"));
        assert!(debug.len() < 20_000, "{} bytes logged", debug.len());
    }

    #[test]
    fn test_blockhash_window_and_gaps() {
        let hashes: Vec<(u64, [u8; 32])> = [5u64, 2, 1, 0]
            .iter()
            .map(|&n| (n, [n as u8 + 1; 32]))
            .collect();
        let env = BlockEnv {
            block_hashes: Arc::new(hashes),
            ..BlockEnv::at(6, 0)
        };
        assert_eq!(env.block_hash(5), [6u8; 32]);
        assert_eq!(env.block_hash(0), [1u8; 32]);
        assert_eq!(env.block_hash(3), [0u8; 32]); // a gap in the selected chain
        assert_eq!(env.block_hash(6), [0u8; 32]); // the executing block
        assert_eq!(env.block_hash(7), [0u8; 32]);

        let far = BlockEnv {
            number: 258,
            ..env.clone()
        };
        assert_eq!(far.block_hash(2), [3u8; 32]); // 256 below: in the window
        assert_eq!(far.block_hash(1), [0u8; 32]); // 257 below: out of it
    }

    /// The binary search answers what a scan of the list answers, for every number
    /// in and around the window, on a newest-first list with gaps.
    #[test]
    fn test_blockhash_search_matches_a_scan() {
        let number = 1_000u64;
        let hashes: Vec<(u64, [u8; 32])> = (number - BLOCKHASH_WINDOW..number)
            .rev()
            .filter(|n| n % 7 != 3)
            .map(|n| (n, keccak256(&n.to_le_bytes()).0))
            .collect();
        let env = BlockEnv {
            block_hashes: Arc::new(hashes.clone()),
            ..BlockEnv::at(number, 0)
        };
        for n in number - BLOCKHASH_WINDOW - 5..number + 5 {
            let scanned = if n >= number || number - n > BLOCKHASH_WINDOW {
                [0u8; 32]
            } else {
                hashes
                    .iter()
                    .find(|(m, _)| *m == n)
                    .map_or([0u8; 32], |(_, h)| *h)
            };
            assert_eq!(env.block_hash(n), scanned, "BLOCKHASH({n})");
        }
    }

    /// PREVRANDAO is keccak256 of a domain tag and the selected parent's hash.
    #[test]
    fn test_prevrandao_is_bound_to_the_parent() {
        let parent = crate::types::Hash([9u8; 32]);
        let mut preimage = b"IronDAG-prevrandao".to_vec();
        preimage.extend_from_slice(&parent.0);
        assert_eq!(prevrandao_for(&parent), keccak256(&preimage).0);
        assert_ne!(
            prevrandao_for(&parent),
            prevrandao_for(&crate::types::Hash([8u8; 32]))
        );
    }

    /// SputnikVM runs an account's code only if `exists` reports the account. A
    /// balance, a nonce or code each make it exist on their own.
    #[test]
    fn test_exists_for_balance_nonce_or_code_alone() {
        let executor = EvmTransactionExecutor::new();
        let funded = Address([1u8; 20]);
        let used = Address([2u8; 20]);
        let contract = Address([3u8; 20]);
        let empty = Address([4u8; 20]);
        executor.state.set_balance(funded, 5);
        executor.state.set_nonce(used, 1);
        executor.state.store_contract(contract, vec![0x60, 0x00]);
        let backend = SputnikBackend::new(
            &executor,
            SputnikVicinity {
                block: BlockEnv::at(1, 0),
                block_gas_limit: crate::blockchain::MAX_BLOCK_GAS,
                chain_id: DEFAULT_CHAIN_ID,
                origin: Address::zero(),
                gas_price: 1,
            },
        );
        for (address, expected) in [
            (funded, true),
            (used, true),
            (contract, true),
            (empty, false),
        ] {
            assert_eq!(
                backend.exists(native_to_sputnik_address(address)),
                expected,
                "{}",
                hex::encode(address.0)
            );
        }
    }

    /// After a restart the in-memory state is empty, and outside a block an account
    /// that is only in the database exists all the same.
    #[test]
    fn test_exists_for_an_account_only_in_the_database() {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open(dir.path().join("db")).unwrap());
        let (funded, used) = (Address([1u8; 20]), Address([2u8; 20]));
        let store = crate::storage::StateStore::new(&db);
        store.put_balance(&funded, 5).unwrap();
        store.put_nonce(&used, 1).unwrap();
        let executor = EvmTransactionExecutor::with_database(db.clone());
        let backend = SputnikBackend::new(
            &executor,
            SputnikVicinity {
                block: BlockEnv::at(1, 0),
                block_gas_limit: crate::blockchain::MAX_BLOCK_GAS,
                chain_id: DEFAULT_CHAIN_ID,
                origin: Address::zero(),
                gas_price: 1,
            },
        );
        assert!(backend.exists(native_to_sputnik_address(funded)));
        assert!(backend.exists(native_to_sputnik_address(used)));
        assert!(!backend.exists(native_to_sputnik_address(Address([4u8; 20]))));
    }

    /// TST-003: Test EVM state persistence across executor restart
    ///
    /// This test verifies that account balances and nonces persist to the
    /// database and can be retrieved after dropping and recreating
    /// the EvmTransactionExecutor.
    #[test]
    fn test_evm_state_persistence_across_restart() {
        // 1. Create a temp directory for the database
        let temp_dir = TempDir::new().expect("Failed to create temp directory");
        let db_path = temp_dir.path().join("evm_test.db");

        // Test account address
        let test_address = Address([0xABu8; 20]);
        let expected_balance: u128 = 1_000_000_000_000_000_000; // 1 ETH in wei
        let expected_nonce: u64 = 42;

        // 2. Create EvmTransactionExecutor with that DB path
        let db = Arc::new(Database::open(&db_path).expect("Failed to open database"));
        let executor = EvmTransactionExecutor::with_database(db);

        // 3. Fund an account (set balance via state)
        executor.state.set_balance(test_address, expected_balance);
        executor.state.set_nonce(test_address, expected_nonce);

        // Also persist to database via StateStore (simulating what ApplyBackend does)
        {
            use crate::storage::StateStore;
            let state_store = StateStore::new(&executor.database.as_ref().unwrap());
            state_store
                .put_balance(&test_address, expected_balance)
                .expect("Failed to persist balance");
            state_store
                .put_nonce(&test_address, expected_nonce)
                .expect("Failed to persist nonce");
        }

        // 4. Verify balance is set in memory
        let balance_before = executor.state.get_balance(test_address);
        let nonce_before = executor.state.get_nonce(test_address);
        assert_eq!(
            balance_before, expected_balance,
            "Balance not set correctly in memory"
        );
        assert_eq!(
            nonce_before, expected_nonce,
            "Nonce not set correctly in memory"
        );

        // Verify database read works
        {
            use crate::storage::StateStore;
            let state_store = StateStore::new(&executor.database.as_ref().unwrap());
            let db_balance = state_store
                .get_balance(&test_address)
                .expect("Failed to read balance from DB")
                .expect("Balance not found in DB");
            let db_nonce = state_store
                .get_nonce(&test_address)
                .expect("Failed to read nonce from DB")
                .expect("Nonce not found in DB");
            assert_eq!(
                db_balance, expected_balance,
                "Balance not persisted to DB correctly"
            );
            assert_eq!(
                db_nonce, expected_nonce,
                "Nonce not persisted to DB correctly"
            );
        }

        // 5. Drop the executor (releases database reference)
        drop(executor);

        // 6. Create a NEW executor from the same DB path
        let db2 = Arc::new(Database::open(&db_path).expect("Failed to reopen database"));
        let executor2 = EvmTransactionExecutor::with_database(db2);

        // 7. Verify the balance persists (read from database via get_account_balance)
        let balance_after = executor2.get_account_balance(test_address);
        let nonce_after = executor2.get_account_nonce(test_address);
        assert_eq!(
            balance_after, expected_balance,
            "Balance did not persist across restart"
        );
        assert_eq!(
            nonce_after, expected_nonce,
            "Nonce did not persist across restart"
        );
    }
}
