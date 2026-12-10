# Module Reference

Complete documentation for all IronDAG blockchain modules. Paths are relative to `irondag-blockchain/`; the module tree is declared in `src/lib.rs`.

---

## Core Modules

### `blockchain` - Core Blockchain

**Location**: `src/blockchain/`

The core blockchain implementation with fine-grained locking for high concurrency.

#### Key Types

| Type | Description |
|------|-------------|
| `Blockchain` | Main blockchain struct with state management |
| `Block` | Header, transactions, hash, optional `zk_proof` |
| `BlockHeader` | Parent hashes, block number, stream, difficulty, timestamp, nonce, base fee, `coinbase`, `hash_version`, `miner_key_hash` (Keccak-256 of the miner's ML-DSA-65 key) and the miner's PQ signature |
| `Transaction` | Transfer or contract call with a PQ signature (`pq_signature`); optional sponsor, multisig, time lock and (with `privacy`) privacy data |

#### Architecture

```rust
pub struct Blockchain {
    database: Option<Arc<Database>>,                   // Persistent storage
    ghostdag: Option<Arc<RwLock<GhostDAG>>>,           // Consensus engine, shared with MiningManager
    blocks: Arc<RwLock<BlocksData>>,                   // Block storage (tokio RwLock)
    accounts: Arc<DashMap<Address, AccountState>>,     // Lock-free account cache
    cached_latest_block_number: Arc<AtomicU64>,        // Atomic height cache
    pub evm_executor: Option<EvmTransactionExecutor>,  // EVM integration
    allow_classical_signatures: bool,                  // false: only PQ signatures authorize txs
    // ... additional components
}
```

#### Key Methods

- `add_block(block)` - Add and validate a new block (local path)
- `add_block_for_sync(block)` - Validate and add a block from a peer; executes it with the same function as `add_block`
- `undo_block(hash)` - Revert a committed block's state from its undo record (`get_block_undo(hash)` reads the record)
- `precheck_transaction(tx)` - Stateless mempool admission check (same signature rule as blocks)
- `get_balance(address)` - Get account balance (no lock)
- `get_nonce(address)` - Get account nonce
- `get_blocks()` - Get all blocks
- `get_latest_block()` - Get the most recent block
- `expected_difficulty(parent_hashes, stream_type)` - Difficulty a new block must declare (LWMA over its ancestry)

#### Block Execution

State is the canonical order of the best tip (design item D3b-3). When a block arrives (`accept_block`):

1. Its transactions are checked for what makes the block invalid on its own: signature, chain ID, bounds, a time lock the block has not reached, and multisig or privacy transactions, which blocks may not carry. A failure rejects the block with `BlockchainError::TransactionFailed { index, tx_hash, reason }` before anything is stored. The miner drops that transaction from its pool and returns the rest.
2. The block joins the canonical order's DAG and GhostDAG and is stored. `CanonicalDag::transition` says which applied blocks to undo and which to apply: usually just this block and any it merges. A block on a losing branch is only stored until a later block merges it. A block that makes another branch best undoes the blocks after the fork, newest first, and applies the new branch. A switch that would undo more than `MAX_REORG_UNDO` (200) blocks is refused.
3. Each block applied executes atomically (design item D3a, `src/blockchain/overlay.rs`): transactions run against a `BlockOverlay` that reads fall through to committed state, and the coinbase credit goes through it too. Each regular transaction writes to a layer of its own; one that fails against the state (wrong nonce, balance too low, an EVM error) is skipped, with no state change, no fee, no receipt and no index entry (D3b-1). State, receipts, a `BlockUndo` record and an applied-block log entry then go to sled in one batch, and sponsor spend and privacy pool deposits are applied. The coinbase is paid fees only for applied transactions.

The miner returns a skipped transaction to its future-nonce queue if it ran before an earlier nonce of its sender, and drops it otherwise. It also takes back transactions a branch switch undid (`take_reorged_transactions`), and its own block's if that block lands on a losing branch.

Recurring payments (`src/recurring/`) are not executed by blocks. Their schedules are registered over RPC on one node only, so they stay a registry until they become signed on-chain transactions.

A contract call that reverts or runs out of gas does not fail the block: it gets a receipt with `success: false`, pays its fee and advances the sender's nonce.

The undo record holds the value before and after for every key the block wrote. `undo_block` restores the old values, removes the receipts and index entries of the transactions the block applied and takes back its pool deposits and sponsor spend. It refuses any block but the last applied one (`last_applied_block`), so blocks are undone newest first. `applied_blocks()` lists the applied order; it is reloaded from the applied-block log at startup, where `resume()` then applies any stored blocks the state is behind on (D3b-4). A stored chain that fails to load stops the node instead of starting it on an empty chain. `get_latest_block()` is the tip the state is applied to.

#### Block Validation

Blocks from peers must pass, in order: timestamp, parent hashes, block number, duplicate transactions, transaction root, proof of work, and the miner's post-quantum header signature. Every non-genesis block must be signed; nodes sign with ML-DSA-65 (`PqAccount::new_dilithium3`), and the key in the signature must hash to `miner_key_hash`. Stream C blocks are rejected, from peers and on the local path.

Transactions without a post-quantum signature are rejected unless `allow_classical_signatures` is set, which only test builds can do: its setter exists under `cfg(test)` and the `test-support` feature (`Transaction::verify_signature_for_consensus`).

---

### `consensus` - GhostDAG Consensus

**Location**: `src/consensus/`

GhostDAG (BlockDAG) consensus algorithm based on Kaspa's protocol.

#### Key Types

| Type | Description |
|------|-------------|
| `GhostDAG` | Main consensus engine |
| `DAGStats` | Statistics about the DAG |
| `HybridDagStorage` | Hot cache (1,000 blocks) + sled storage |
| `DagStorageConfig` | Hot cache size and checkpoint depth (100 confirmations) |
| `order::CanonicalDag` | Canonical execution order computed from block headers (D3b-2) |

#### Blue Score Calculation

Fork 3: `CanonicalDag` classifies every block with `consensus::kcluster` (k = `KCLUSTER_K` = 16, depth bound `KCLUSTER_DEPTH` = 200). A block's selected parent is its parent with the most blue work. Its merge set (its past outside the selected parent's past) is taken by score then hash, and each block in it is blue only if at most k blues are in its anticone and no blue in that anticone already has k. A candidate whose check would read more than 200 heights below the selected parent is red, which bounds the cost per block. `--ghostdag-k` (default 4, range 1 to 64) caps the parents a miner names; it is not the k-cluster parameter.

```
Score     = max(parent scores) + 1
Blue Work = blue work of the selected parent + own work of the blue merge-set blocks + own work
```

A red block keeps its place in the execution order and its transactions apply, but it earns no reward and its coinbase share of fees is burned (`Blockchain::credit_coinbase`). Its colour is fixed by the chain block that merges it, and `Transition::red` carries it to execution, so a reorg that recolours a block undoes and reapplies it with the new colour.

Fork choice ranks by blue work (cumulative proof of work), then blue score, timestamp and hash. Tips offered to miners and the block ordering use it, so a longer branch of easy blocks loses to a shorter branch with more work. State is still applied as blocks arrive, so switching which state a node holds needs design item D3 (see [POST_QUANTUM_THREAT_MODEL.md](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/POST_QUANTUM_THREAT_MODEL.md), D8).

#### Key Methods

- `add_block(block)` - Add block to DAG and recalculate consensus
- `get_ordered_blocks()` - Get blocks in final consensus order
- `get_blue_set()` - Get blue (selected) blocks
- `get_blue_score(hash)` - Get blue score for a block
- `get_blue_work(hash)` - Get cumulative work for a block
- `is_blue(hash)` - Whether the block is blue in the best tip's view
- `get_tips()` - Current DAG tips, most work first

#### Canonical Order (`src/consensus/order.rs`)

`get_ordered_blocks()` is a fork-choice ranking (heaviest first), not an order to execute in. `CanonicalDag` defines one, the same on every node that holds the same blocks (design item D3b-2):

1. A block's selected parent is its parent ranked first by fork choice.
2. The order of a block is its selected parent's order, then its merge set (blocks in its past that are not in the selected parent's past) sorted by work then hash, then the block itself.
3. State follows the order of the best tip. Extending the best tip only appends; a late side block is merged by a later block.

Methods: `CanonicalDag::new(nodes)`, `insert`, `remove_tip`, `selected_parent`, `selected_chain`, `best_tip`, `order(tip)`, `canonical_order()`, and `transition(applied, max_undo)`, which `Blockchain` follows when blocks arrive (D3b-3).

---

### `evm` - Ethereum Virtual Machine

**Location**: `src/evm/`

EVM integration using SputnikVM (`evm` 0.41) with `Config::shanghai()` (PUSH0 supported).

#### Key Types

| Type | Description |
|------|-------------|
| `EvmTransactionExecutor` | Main EVM executor |
| `EvmState` | In-memory EVM state |
| `ExecutionResult` | Result of EVM execution |
| `ParallelEvmExecutor` | Groups independent transactions into parallel batches (`evm/parallel.rs`) |

#### Supported Operations

- Contract deployment (CREATE)
- Contract calls (CALL)
- Storage read/write (SLOAD/SSTORE)
- Balance transfers

#### Key Methods

```rust
// Deploy a contract
pub fn deploy_contract(
    &self,
    from: Address,
    code: Vec<u8>,
    value: u128,
    gas_limit: u64,
    nonce: u64,
    block_number: u64,
    block_timestamp: u64,
) -> Result<(Address, ExecutionResult), String>

// Call a contract
pub fn call_contract(
    &self,
    from: Address,
    to: Address,
    data: Vec<u8>,
    value: u128,
    gas_limit: u64,
    block_number: u64,
    block_timestamp: u64,
) -> Result<ExecutionResult, String>
```

Inside a block the executor runs through `execute_in_block`: it reads and writes the block's overlay (`evm::BlockState`) and never writes to sled itself. A revert or an execution error such as out of gas returns `success == false`; the block stays valid, the sender pays the fee and the receipt records the failure. `deploy_contract`, `call_contract` and `execute_transaction` are for direct use outside a block and still write straight to the database.

Blocks are applied atomically (design item D3a), in the canonical DAG order of the best tip (D3b-3).

---

### `sharding` - Horizontal Sharding

**Location**: `src/sharding/`

Horizontal sharding with cross-shard transaction support. Off by default.

#### Key Types

| Type | Description |
|------|-------------|
| `ShardManager` | Manages all shards |
| `Shard` | Individual shard with its own blockchain |
| `ShardConfig` | Shard count, strategy, optional WAL path, pending-tx timeout |
| `CrossShardTransaction` | Cross-shard transaction data |
| `AssignmentStrategy` | How addresses map to shards |

#### Assignment Strategies

| Strategy | Description |
|----------|-------------|
| `ConsistentHashing` | Blake3 hash of address mod shard count |
| `RoundRobin` | Currently uses the same Blake3 hashing as `ConsistentHashing` |
| `AddressBased` | First 8 address bytes mod shard count |

#### Cross-Shard Flow

```
1. Source shard validates and deducts funds
2. Message sent via async channel (optionally logged to a WAL and replayed on startup)
3. Target shard credits funds once the source block is confirmed
4. Pending transactions that time out are marked Failed and refunded
```

---

### `mining` - BraidCore Mining

**Location**: `src/mining.rs`, `src/mining/`

BraidCore mining with two proof-of-work streams and a third stream that is not accepted from peers.

#### Mining Streams

| Stream | Algorithm | Target | Reward | Max txs |
|--------|-----------|--------|--------|---------|
| Stream A | Blake3 | 10 s | 50 IDAG | 10,000 |
| Stream B | Argon2d, 64 MiB (CPU; GPU backend not implemented) | 5 s | 25 IDAG | 5,000 |

Stream C (no proof of work) is not mined, and its blocks are refused on every path. New transactions go only to the pools of the streams that are mining.

Rewards halve every 12,614,400 blocks (`HALVING_INTERVAL`). Every node, while executing a block, pays the reward plus the coinbase share of fees to the header's `coinbase` (design item D2, `Blockchain::credit_coinbase`). The coinbase is covered by the proof-of-work hash and the signed header, so a relayer cannot redirect it. Of each fee the sender pays (`tx.fee`), the base-fee part (base fee per gas times gas limit, capped at the fee) is burned and the rest is split 50/50 between burning and the coinbase (`mining::split_transaction_fee`). Stream B uses Argon2d at 64 MiB per hash: memory-hard, GPU-mineable, not ASIC-proof (design item D7).

#### Key Types

| Type | Description |
|------|-------------|
| `MiningManager` | Main mining coordinator and per-stream transaction pools |
| `ParentHashCoordinator` | Parent selection across streams |
| `OrderingPolicy` | Transaction ordering: `Fifo` (default), `Random`, `FeeBased`, `Hybrid`, `TimeWeighted` |
| `FairnessAnalyzer` / `FairnessMetrics` | Reordering distance and front-run, back-run and sandwich detection |

---

### `pow` - Proof of Work

**Location**: `src/pow.rs`

Proof of work hash functions, difficulty, and the transaction Merkle root.

#### Hash Functions

```rust
pub fn hash_blake3(header: &BlockHeader, transactions_root: &Hash) -> Hash      // Stream A
pub fn hash_argon2d(header: &BlockHeader, transactions_root: &Hash) -> Hash     // Stream B, Argon2d 64 MiB, t=1, p=1
pub fn calculate_transactions_root(transaction_hashes: &[Hash]) -> Hash        // Keccak256 Merkle root
pub fn transactions_commitment(transactions: &[Transaction]) -> Hash           // what the PoW hashes take as transactions_root (Fork 3)
```

The Merkle root is domain separated: interior nodes hash with prefix `0x01`, odd nodes are carried up unchanged, and the root hashes prefix `0x02` with the leaf count.

#### Difficulty

- `difficulty` is the expected number of hashes; the target is `(2^256 - 1) / difficulty`
- Target block time: 10 seconds (Stream A), 5 seconds (Stream B)
- Required difficulty: LWMA over the 61 most recent same-stream blocks in the block's ancestry (`pow::lwma_next_difficulty`, `Blockchain::expected_difficulty`)
- Solve times are clamped to 1 to 6 times the target; the starting values (512 for Stream A, 32 for Stream B) are also the floor
- Miners cannot choose the value; a block declaring any other difficulty is rejected. A peer block is checked only once all its parents are known (until then it is held as an orphan), and a block whose ancestry cannot be walked is rejected
- A block's timestamp may not precede the median of its 11 most recent ancestors (`Blockchain::median_time_past`), and may be at most 15 seconds ahead of the receiving node's clock

---

### `storage` - Persistent Storage

**Location**: `src/storage.rs`

Persistent storage using the sled embedded database. Keys are binary `[version][type][entity]`; contract code above 512 bytes is zstd-compressed. An exclusive `db.lock` file prevents two processes opening the same database.

#### Key Types

| Type | Description |
|------|-------------|
| `Database` | Main database wrapper |
| `BlockStore` | Block storage operations |
| `StateStore` | Account state storage |
| `ParentChildStore` | DAG parent and child links |
| `SnapshotManager` | zstd-compressed state snapshots |
| `StorageMigrator` | Migrates legacy string keys to the binary format |

#### Storage Operations

```rust
// Block storage (BlockStore)
pub fn put(&self, block: &Block) -> BlockchainResult<()>
pub fn get(&self, hash: &Hash) -> BlockchainResult<Option<Block>>
pub fn get_all_blocks(&self) -> BlockchainResult<Vec<Block>>

// State storage (StateStore)
pub fn put_balance(&self, address: &Address, balance: u128) -> BlockchainResult<()>
pub fn get_balance(&self, address: &Address) -> ...
pub fn put_contract_code(&self, address: &Address, code: Vec<u8>) -> BlockchainResult<()>
pub fn get_contract_code(&self, address: &Address) -> BlockchainResult<Option<Vec<u8>>>
```

---

## Advanced Modules

### `account_abstraction` - Smart Contract Wallets

**Location**: `src/account_abstraction/`

ERC-4337 style account abstraction with smart contract wallets.

#### Features

- **Multi-signature wallets**: M-of-N signing
- **Social recovery**: Guardian-based account recovery
- **Spending limits**: Daily/transaction limits
- **Batch transactions**: Multiple operations in one tx

#### Key Types

| Type | Description |
|------|-------------|
| `SmartContractWallet` | Main wallet struct |
| `WalletFactory` | Creates new wallets |
| `WalletRegistry` | Tracks all wallets |
| `MultiSigManager` | Multi-sig transaction handling |
| `SocialRecoveryManager` | Recovery operations |
| `BatchManager` | Batch transaction handling |

---

### `gas_sponsorship` - Sponsored Fees

**Location**: `src/gas_sponsorship.rs`

`SponsorRegistry` holds `SponsorPolicy` entries (which senders, how much per transaction, for how long). The registry is node-local; a consensus-checked sponsorship field is design item D4.

---

### `oracles` - Built-In Oracle Network

**Location**: `src/oracles/`

Native oracle system for price feeds and randomness.

#### Components

| Component | Purpose |
|-----------|---------|
| `OracleRegistry` | Register and manage oracle nodes |
| `PriceFeedManager` | Aggregate price data |
| `VrfManager` | Verifiable random function |
| `OracleStaking` | Stake management and slashing |

#### Configuration

```rust
pub struct OracleConfig {
    pub min_stake: u128,              // 1 IDAG default
    pub min_oracles_per_feed: usize,  // 3 default
    pub slashing_percentage: f64,     // 10% default
    pub price_update_frequency: u64,  // 60 seconds
}
```

---

### `privacy` - zk-SNARK Privacy Layer

**Location**: `src/privacy/`

Compiled only with the off-by-default `privacy` feature. The pairing-based primitives below are not post-quantum and are due to be replaced (design item D6 in [POST_QUANTUM_THREAT_MODEL.md](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/POST_QUANTUM_THREAT_MODEL.md)).

#### Components

| Component | Purpose |
|-----------|---------|
| `PrivacyManager` | Coordinate privacy operations |
| `PrivacyProver` | Generate zk-SNARK proofs |
| `PrivacyVerifier` | Verify proofs |
| `NullifierSet` | Prevent double-spending |
| `PedersenCommitment` | Hide transaction amounts |

#### Cryptographic Primitives

- **Curve**: BN254 (arkworks 0.5)
- **Proof System**: Groth16
- **Commitment**: Pedersen
- **Merkle Tree**: 20 levels (about 1M notes)

Related modules: `zk` (`src/zk/`, Groth16 state-transition circuit, gated on `privacy`) and `privacy_pool` (`src/privacy_pool.rs`, fixed-denomination pool that runs in stub mode with no proof and no on-chain privacy).

---

### `pqc` - Post-Quantum Cryptography

**Location**: `src/pqc/`

Quantum-resistant cryptographic operations, all pure Rust (RustCrypto crates).

#### Algorithms

| Algorithm | FIPS Standard | Crate | Purpose |
|-----------|--------------|-------|---------|
| ML-DSA-65 | FIPS 204 | `ml-dsa` =0.1.2 | Block header signing, transaction auth, P2P auth. Secret keys are 32-byte seeds |
| SLH-DSA-SHA2-192s | FIPS 205 | `slh-dsa` =0.2.0-rc.5 | Hash-based transaction signatures |
| SQIsign level III | NIST additional signatures, round 3 (not a standard) | `sqisign-rs`, `sqisign-verify` =0.6.1 | Compact opt-in transaction signatures (Fork 3): 129-byte keys, 306-byte signatures, about 80 times ML-DSA-65's verification work, paid for in gas (`PqAccountType::verification_gas`). Malleable, so blocks commit to signature bytes (`Transaction::witness_hash`) |

All sign under a context string per purpose (SQIsign, which takes no context argument, signs the length-prefixed context in front of the message hash) (`SignaturePurpose`): `IronDAG-tx-v1` (transactions), `IronDAG-block-v1` (block headers), `IronDAG-peer-v1` (P2P auth) and `IronDAG-genesis-v1` (genesis allocations).

The enum variants keep their old names for wire compatibility: `PqAccountType::Dilithium3` is ML-DSA-65 and `PqAccountType::SphincsPlus` is SLH-DSA-SHA2-192s. `PqAccountType::Ed25519` is never a valid PQ signature. `PqAccountType::SqiSign3` is SQIsign level III.

#### Key Types

| Type | Description |
|------|-------------|
| `PqAccount` | Post-quantum account (ML-DSA-65, SLH-DSA or SQIsign level III) |
| `PqSignature` | ML-DSA-65, SLH-DSA or SQIsign signature with public key |

---

### `verkle` - Verkle Trees

**Location**: `src/verkle/`

Verkle tree implementation for stateless clients. Off by default (`enable_verkle`). Real KZG commitments need the `privacy` feature; without it `KzgCommitment` and `KzgProof` are 32-byte placeholders.

#### Key Types

| Type | Description |
|------|-------------|
| `VerkleTree` | Main tree structure |
| `VerkleState` | State backed by Verkle tree |
| `StateProof` | Proof for state access |
| `ProofVerifier` | Verify state proofs |

---

### `security` - Security

**Location**: `src/security/`

Rule-based security and fraud detection.

#### Components

| Component | Purpose |
|-----------|---------|
| `FraudDetector` | Pattern-based fraud detection |
| `RiskScorer` | Address and transaction risk scoring |
| `ForensicAnalyzer` | Fund tracing and analysis |
| `SecurityPolicyManager` | Dynamic security policies |
| `SecurityHardening` | Per-IP rate limits, whitelist/blacklist, auto-ban |

#### Pattern Rules

`FraudDetector` checks each transaction against `PatternRule` heuristics:

| Rule | Matches |
|------|---------|
| `HoneypotPattern` | Contract deployment with small value |
| `MixerPattern` | Round-value transfers with no data |
| `PhishingPattern` | Zero-value calls with short data |
| `SuspiciousValuePattern` | Zero or very large values |

---

### `rpc` - JSON-RPC and gRPC Servers

**Location**: `src/rpc.rs`, `src/rpc/`

Ethereum-compatible JSON-RPC API, plus gRPC v1 (`rpc/grpc.rs`) and the optional binary gRPC v2 (`rpc/v2.rs`). Both gRPC servers bind 127.0.0.1. `rpc/rate_limit.rs` holds the token-bucket limiters.

#### Supported Methods (excerpt)

| Method | Description |
|--------|-------------|
| `eth_chainId` | Get chain ID |
| `eth_blockNumber` | Get current block number |
| `eth_getBalance` | Get account balance |
| `eth_getTransactionCount` | Get account nonce |
| `eth_sendRawTransaction` | Submit signed transaction |
| `eth_call` | Execute read-only call |
| `eth_getCode` | Get contract bytecode |
| `eth_getStorageAt` | Read contract storage |
| `eth_getBlockByNumber` | Get block by number |
| `eth_getBlockByHash` | Get block by hash |
| `eth_getTransactionReceipt` | Get transaction receipt |

---

### `governance` - Governance and Node Longevity

**Location**: `src/governance/`

Node identity, longevity tracking, and scheduled protocol upgrades.

#### Components

| Component | Purpose |
|-----------|---------|
| `NodeRegistry` / `LongevityTracker` | Node registration and longevity records |
| `NodeIdentity` | Node identity with hardware fingerprint |
| `NodeLongevity` | Active days, blocks mined, uptime index |

---

### `network` - P2P Networking

**Location**: `src/network.rs`, `src/network/`, `src/quic_transport.rs`

Peer-to-peer networking over QUIC (TLS 1.3 on `aws-lc-rs`, hybrid X25519MLKEM768 key exchange only, no plaintext fallback). Peers are authenticated with ML-DSA-65 node keys on the first stream of each connection (type 0x04, ALPN `irondag/5`). Gossip and sync messages carry no signatures of their own (D5-5).

#### Features

- Block propagation (full and compact blocks)
- Transaction gossip
- Peer discovery (bootstrap peers, peer exchange, optional STUN in `network/stun.rs`)
- Chain synchronization (`network/sync.rs`, orphan pool)

---

## Supporting Modules

| Module | Location | Purpose |
|--------|----------|---------|
| `types` | `src/types.rs` | Common type definitions (chain ID 11568) |
| `error` | `src/error.rs` | Error types |
| `config` | `src/config.rs` | Configuration loading |
| `node` | `src/node/` | Node startup and wiring (`Node`, `NodeConfig`) |
| `metrics` | `src/metrics.rs` | Prometheus metrics |
| `reputation` | `src/reputation.rs` | Address reputation |
| `light_client` | `src/light_client.rs` | Light client verification against Verkle state roots. Works only with Verkle on (`enable_verkle`, off by default), so the testnet doesn't use it |
| `quic_transport` | `src/quic_transport.rs` | QUIC endpoint and TLS certificates |
| `recurring` | `src/recurring/` | Recurring payment registry (RPC only; not executed by blocks) |
| `stop_loss` | `src/stop_loss/` | Stop-loss orders |

---

## Next Steps

- [Dependencies](Dependencies) - External libraries
- [API Reference](API-Reference) - JSON-RPC documentation
- [Getting Started](Getting-Started) - Setup guide
