# IronDAG JSON-RPC API Reference

## Connection

- **Default endpoint**: `http://localhost:8546`
- **CORS**: Configurable via `--cors-origin` flag or `cors_origins` in TOML config
- **Authentication**: API key required by default; disable with `--rpc-no-auth` (dev only)
- **Rate limiting**: 1000 requests/minute per IP default (configurable via `--rpc-rate-limit`). An IPv6 /64 counts as one IP. The node tracks at most 100,000 sources per limiter. When that table is full, a new source is refused until a sweep frees room (it tries once a second); sources already tracked are unaffected
- **Batches**: up to 100 calls in one request, each counted against the rate limit. Four run at a time, and a reply that would pass 10 MiB stops at that point with a `Response too large` error
- **Burst size**: 50 requests default (configurable via `--rpc-burst-size`)

### Authentication

By default, the RPC server requires API key authentication via the `X-API-Key` header:

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-api-key" \
  -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
```

Public methods (no auth required). They are reads served from an index or the account map, enough for a block explorer; the per-IP rate limit still applies:
- `eth_blockNumber`, `eth_chainId`, `eth_syncing`, `net_version`, `net_peerCount`, `web3_clientVersion`
- `eth_getBlockByNumber`, `eth_getBlockByHash`
- `eth_getTransactionByHash`, `eth_getTransactionReceipt`
- `eth_getBalance`, `eth_getTransactionCount`
- `irondag_getDagStats`, `irondag_getTps`, `irondag_getBlocksByStream`, `irondag_getStreamCounts`, `irondag_getNetworkHealth`, `irondag_getAddressTransactions`

Everything else, including sending transactions and node control, needs the key.

On the same port, `GET /health` and `GET /ready` need no key. `GET /metrics` (Prometheus text) needs it when the node has one, sent as `X-API-Key` or as `Authorization: Bearer <key>`; the Prometheus configs under `grafana/prometheus/` send it from a Compose secret. A wrong key counts against the rate limit, and over the limit `/metrics` answers `429`.

---

## Block tags

Where a method takes a block, it accepts a hex block number or one of these tags:

- `"latest"`, `"pending"`: the newest block this node has applied.
- `"finalized"`, `"safe"`: the same block, 200 blocks (`MAX_REORG_UNDO`) below the newest in the order this node applied blocks in, counting both streams. The node refuses any branch switch that would undo more than 200 blocks, so it never undoes this one. That finality is this node's, and probabilistic for the network: if the network settled on a branch that forked off deeper, this node would stay on its own branch rather than switch. Until the chain has 201 applied blocks there is none, and `eth_getBlockByNumber` returns `null` for these tags.

---

## Standard Ethereum Methods

### eth_blockNumber
Returns the current latest block number.

**Parameters**: None

**Returns**: `String` - Hex block number

```json
{
  "jsonrpc": "2.0",
  "method": "eth_blockNumber",
  "params": [],
  "id": 1
}
```

### eth_getBalance
Returns the balance of an address.

**Parameters**:
- `address`: String (hex address, 0x + 40 chars)
- `blockNumber`: String (block tag or hex block number). Accepted but ignored: the node answers from the newest state it has applied.

**Returns**: `String` - Hex balance in wei

```json
{
  "jsonrpc": "2.0",
  "method": "eth_getBalance",
  "params": ["0x0101010101010101010101010101010101010101", "latest"],
  "id": 1
}
```

### eth_getTransactionCount
Returns the nonce for an address.

**Parameters**:
- `address`: String (hex address)
- `blockNumber`: String (block tag or hex). Accepted but ignored: the node answers from the newest state it has applied.

**Returns**: `String` - Hex nonce (the confirmed nonce; the next transaction from this address must use it)

```json
{
  "jsonrpc": "2.0",
  "method": "eth_getTransactionCount",
  "params": ["0x0101010101010101010101010101010101010101", "latest"],
  "id": 1
}
```

### eth_getBlockByNumber
Returns block information by block number. Several blocks can share a number in the DAG; this returns the first of them in the order the node applied blocks, or, if none of them is applied, the one with the lowest hash. Nodes holding the same blocks return the same one.

**Parameters**:
- `blockNumber`: String ("latest", "pending", "safe", "finalized", or hex). "earliest" is not supported; use "0x0".
- `fullTransactions`: Boolean. Ignored: `transactions` always holds transaction hashes.

**Returns**: `Object` - Block data. Some fields differ from Ethereum:

- `size`: bytes of the whole block, signatures included.
- `stateRoot`: what the header commits, which is the state its selected parent left, not the state after this block.
- `totalDifficulty`: the same value as `cumulativeWork`.
- `baseFeePerGas`: the base fee in the block's header. Stream A and Stream B each have their own, so it can differ between neighbouring blocks.
- `receiptsRoot`: zero. Blocks commit no receipts.
- `transactionsRoot`: the Merkle root of the transaction hashes, as in gRPC v2. It is not an Ethereum trie root. The proof of work covers it together with a second root over the signatures and keys (SPEC.md, ENC-3 and ENC-4).
- `logsBloom`: Ethereum's bloom filter over the logs `eth_getLogs` lists for the block. The header doesn't commit it.
- `gasUsed`: the sum of the receipts' `gasUsed`. A transaction that did not run in this block, such as a copy of one a parallel block ran, counts nothing. One that ran with no stored receipt counts 21,000 plus its signature surcharge, or its whole gas limit if it has data.

```json
{
  "jsonrpc": "2.0",
  "method": "eth_getBlockByNumber",
  "params": ["latest", true],
  "id": 1
}
```

### eth_getBlockByHash
Returns block information by block hash.

**Parameters**:
- `blockHash`: String (0x + 64 hex chars)
- `fullTransactions`: Boolean. Ignored, as above.

**Returns**: `Object` - Block data

### eth_getTransactionByHash
Returns transaction information by hash.

**Parameters**:
- `transactionHash`: String (0x + 64 hex chars)

**Returns**: `Object` - `hash`, `from`, `to`, `value`, `gas`, `gasPrice`, `nonce`, `input`, `blockHash`, `blockNumber` and `transactionIndex`, or `null` if the transaction is not in a block. `to` is `null` for a transaction that creates a contract, here and in the receipt. There is no `v`, `r` or `s`, because signatures are post-quantum.

### eth_sendRawTransaction and eth_sendTransaction

**Not usable on IronDAG.** `eth_sendRawTransaction` takes a transaction signed with ECDSA, and the chain accepts only post-quantum signatures. `eth_sendTransaction` asks the node to sign, and the node holds no keys. Both answer at once with error `-32004` (invalid transaction). Use [`irondag_sendRawTransaction`](#irondag_sendrawtransaction).

### eth_getTransactionReceipt
Returns the receipt for a transaction.

**Parameters**:
- `transactionHash`: String

**Returns**: `Object` - Receipt data with `status`, `gasUsed`, `effectiveGasPrice`, `logs`, etc. `gasUsed` times `effectiveGasPrice` is the fee charged; the rest of the transaction's fee is not taken. A log's `logIndex` counts over the whole block.

### eth_getLogs
Returns the events contracts emitted, by block range, contract address and topics. Needs the API key.

**Parameters**:
- `filter`: Object, every field optional:
  - `fromBlock`, `toBlock`: String (hex, "earliest", "latest", "pending", "safe" or "finalized"). Both default to "latest".
  - `blockHash`: String. Searches that one block, in place of `fromBlock` and `toBlock`.
  - `address`: String or an array of them. Any contract if left out.
  - `topics`: Array of up to four positions. Each is a topic, an array of topics of which one must match, or `null` for any topic.

**Returns**: `Array` - The matching logs, by block number: `address`, `topics`, `data`, `blockNumber`, `blockHash`, `transactionHash`, `transactionIndex`, `logIndex` and `removed` (always `false`).

```json
{
  "jsonrpc": "2.0",
  "method": "eth_getLogs",
  "params": [{
    "fromBlock": "0x4b000",
    "toBlock": "latest",
    "address": "0x0101010101010101010101010101010101010101"
  }],
  "id": 1
}
```

Several blocks can share a number in the DAG, and the search covers every one that is applied. A transaction in two parallel blocks is listed once, under the block it applied in. `blockNumber` and `logIndex` alone therefore don't identify a log; use `blockHash` and `logIndex`.

**Following new events**: a block can be merged after blocks with higher numbers, and its logs then appear at a number you have already searched. A branch switch can also move or remove recent logs. Search about the last 400 block numbers again each time, and drop the logs you already have.

**Limits**: one call searches at most 10,000 block numbers (error `-32602` above that) and returns at most about 10 MB (`-32000`, "Too many logs for one reply"). A filter takes up to 1,000 addresses, and 1,000 topics per position. If the chain switches branches during the search, the node answers `-32000` and you can retry. A `blockHash` the node doesn't have, or "finalized" on a chain too short to have such a block, is `-32007`.

### eth_call
Executes a read-only contract call.

**Parameters**:
- `callObject`: Object with `from`, `to`, `data` (or `input`), `value`, `gas`, `gasPrice`
- `blockNumber`: String (block tag or hex)

**Returns**: `String` - Return data hex

Every field is a hex string. One of another type, such as a `value` given as a JSON number, is error `-32602`, here and in `eth_estimateGas`. A null field counts as left out.

The call runs on top of the latest block, under the rules the next block will use. Before Fork 5, a call to an address without contract code (a plain account or a precompile), or a call with no data, is an error, since a block would skip that transaction. Under Fork 5 it runs as on Ethereum: a plain account returns `0x`, a precompile its output.

Without `gas` the call may use 30,000,000, what a block allows, and a higher `gas` is cut to that. Gas estimates follow the same rule.

If the contract reverts, the error is code `3`, "execution reverted", and its `data` field holds the bytes the contract returned. Client libraries such as ethers.js decode the reason from them. Any other failure, such as running out of gas, is `-32000` "Contract call failed: ...".

The call runs outside the chain lock, so a long one doesn't hold up blocks. A node runs calls on half its CPUs at most (gas estimates and gRPC v2 calls included), and the rest wait their turn. If a block's state is written while a call runs, the call may have read some of the old state and some of the new, so it runs again. When that happens three times in a row the node answers `-32000` ("The chain state changed while the call ran, please retry"). A gas estimate then falls back to its guess from the data size.

### eth_estimateGas
Estimates gas for a transaction.

**Parameters**:
- `transaction`: Object with `from`, `to`, `data` (or `input`), `value`

**Returns**: `String` - Hex gas estimate

A transfer is 21,000; a call is simulated and gets the gas it used plus a tenth. Clearing storage earns a refund, but only when the call ends, so the estimate counts the gas before the refund and the receipt can show less. Every estimate then adds 6,000 for the signature check of ML-DSA-87, the desktop wallet's default scheme. ML-DSA-65 needs no surcharge, and gas is charged only as used, so the extra 6,000 costs nothing. An SLH-DSA-SHA2-192s sender must add another 48,000 and a SQIsign sender another 784,000, or the node refuses the transaction for too low a gas limit.

A call or deployment that fails gets the same error as from `eth_call` instead of an estimate, since the transaction would fail in a block and still pay its fee.

### eth_gasPrice
Returns the current gas price.

**Parameters**: None

**Returns**: `String` - Hex gas price in wei: the latest block's base fee plus a 0.1 gwei tip

### eth_chainId
Returns the chain ID.

**Parameters**: None

**Returns**: `String` - Hex chain ID (default: 0x539 = 1337)

### eth_syncing
Returns sync status.

**Parameters**: None

**Returns**: `false` when the node is not catching up. While it is catching up from a peer (a sync has added more than 24 blocks and mining is paused for it), an object:
- `startingBlock`: the block number the node had when catching up began
- `currentBlock`: its block number now (the same as `eth_blockNumber`)
- `highestBlock`: the highest block number downloaded so far. Blocks arrive in pages, so this rises as the sync goes and is not the peer's final height.

### eth_getCode
Returns contract bytecode at an address.

**Parameters**:
- `address`: String (hex address)
- `blockNumber`: String (block tag or hex). Accepted but ignored: the node answers from the newest state it has applied.

**Returns**: `String` - Bytecode hex

### eth_getStorageAt
Returns storage value at a slot.

**Parameters**:
- `address`: String (hex address)
- `slot`: String (hex slot, 0x + 64 chars)
- `blockNumber`: String (block tag or hex). Accepted but ignored: the node answers from the newest state it has applied.

**Returns**: `String` - Storage value hex (32 bytes)

### eth_getBlockTransactionCountByNumber
Returns transaction count in a block.

**Parameters**:
- `blockNumber`: String (block tag or hex)

**Returns**: `String` - Hex transaction count

### eth_feeHistory
Returns the base fees and gas-used ratios of the last 10 blocks the node has, of both streams.

**Parameters**: Ignored.

**Returns**: `Object` - `oldestBlock`, `baseFeePerGas`, `gasUsedRatio` and `reward`, which is always 0.1 gwei

### eth_maxPriorityFeePerGas
Returns the suggested tip per gas.

**Parameters**: None

**Returns**: `String` - Always `0x5f5e100` (0.1 gwei)

---

## Network Methods

### net_version
Returns the network version (chain ID as string).

**Parameters**: None

**Returns**: `String` - Chain ID

### web3_clientVersion
Returns the node's name and version. web3.py's `is_connected()` calls it.

**Parameters**: None

**Returns**: `String` - `irondag/v1.0.0`. The number doesn't change with each testnet release; `forks` in `irondag_getNetworkHealth` shows which forks a node knows

### net_peerCount
Returns the number of connected peers.

**Parameters**: None

**Returns**: `String` - Hex peer count

---

## IronDAG-Specific Methods

Where a method here takes an optional number, send a JSON number or `0x` hex. Null counts as left out, and anything else is error `-32602`.

### DAG & Consensus

#### irondag_getDagStats
Returns GhostDAG statistics.

**Parameters**: None

**Returns**: `Object`
```json
{
  "total_blocks": 1234,
  "blue_blocks": 1200,
  "red_blocks": 34,
  "total_transactions": 5678,
  "total_size_bytes": 1234567,
  "avg_block_size": 1000,
  "avg_txs_per_block": 4.5,
  "coins_issued": "0x88b60bcf089a3b80000"
}
```

`coins_issued` is in base units, hex: the genesis allocations plus the rewards of every blue block, burned coins included. It is the count the supply cap uses (SPEC RWD-5).

#### irondag_getNetworkHealth
Returns what peers have done to this node since it started, for the [adversarial testnet program](testnet/ADVERSARIAL.md): blocks refused by reason, orphans, reorgs and peers. Public, and it contains no peer addresses. Every total starts at zero when the node starts, at `node_started_at` (Unix seconds).

Refusal reasons: `pow_stream_a`, `pow_stream_b` (wrong proof of work or difficulty), `stream_b_unchecked` (a Stream B block dropped before checking: the sender's verification budget was spent or the Stream B pool was full), `signature`, `parents`, `timestamp`, `size`, `commitment` (transaction root or cumulative work), `reorg_too_deep`, `rules_version` (made under other consensus rules than its block number requires: one of the two nodes is outdated) and `other`.

`forks` lists each consensus change with a set height: `name`, `height`, `active` and `blocks_remaining`. It is empty while none is planned. `peers_not_ready` counts connected peers that do not know a planned fork, and `peers_on_newer_rules` those that know a newer one than this node, which then needs an update.

```json
{
  "node_started_at": 1797060300,
  "blocks_refused": { "pow_stream_a": 0, "pow_stream_b": 3, "stream_b_unchecked": 0, "signature": 1, "parents": 0, "timestamp": 0, "size": 0, "commitment": 0, "reorg_too_deep": 0, "rules_version": 0, "other": 0 },
  "orphans_stored": 12,
  "orphans_evicted": 0,
  "orphan_pool_blocks": 2,
  "orphan_pool_bytes": 9120,
  "reorgs": 4,
  "reorg_blocks_undone": 9,
  "reorg_depth_max": 3,
  "peers_connected": 2,
  "peers_banned": 1,
  "forks": [],
  "peers_not_ready": 0,
  "peers_on_newer_rules": 0
}
```

The same totals are on `/metrics` as `irondag_blocks_refused_total{reason}`, `irondag_orphans_stored_total`, `irondag_orphans_evicted_total`, `irondag_orphan_pool_blocks`, `irondag_orphan_pool_bytes`, `irondag_reorgs_total`, `irondag_reorg_blocks_undone_total` and `irondag_reorg_depth_max`, with `irondag_dag_blue_blocks` and `irondag_dag_red_blocks`.

#### irondag_getBlueScore
Returns the blue score for a block.

**Parameters**:
- `blockHash`: String

**Returns**: `String` - Hex blue score, `"0x0"` for a block the node doesn't have

#### irondag_getTps
Returns transactions per second over a duration: those that ran in blocks of the last `durationSeconds`, divided by `durationSeconds`. A transaction that parallel blocks share counts once.

**Parameters**:
- `durationSeconds`: Number (default: 60, at most 3600)

**Returns**: `String` - TPS as a decimal, such as `"1.25"`

#### irondag_getBlocksByStream
Returns blocks filtered by stream type.

**Parameters**:
- `streamType`: String ("A", "B", or "C"; default "A")
- `count`: Number (default 10, max 25)

**Returns**: `Array` - Block objects

### Mining Methods

#### irondag_getMiningStatus
Returns current mining status.

**Parameters**: None

**Returns**: `Object` with mining state

#### irondag_startMining
Starts mining (if stopped), with the streams the node mined before: a node run with `--single-stream` stays on Stream A. A node that is already mining keeps its running miners.

**Parameters**: None

**Returns**: `Object` - `status` is `"started"`, or `"already_running"` when the node was mining already. A node started without `--miner-address` has nowhere to send the rewards and answers with error `-32000`

#### irondag_stopMining
Stops mining.

**Parameters**: None

**Returns**: `Object` - `status` is `"stopped"`

#### irondag_getMiningDashboard
Returns mining statistics over the last 100 blocks.

**Parameters**: None

**Returns**: `Object` with `total_blocks`, `recent_sample_size`, `sample_span_seconds`, `miner_address` (the node's reward address, also set when it does not mine) and, per stream, `blocks_in_sample`, `blocks_mined` (blocks that paid this node's miner address), `earnings` (their block reward; red blocks pay nothing and fee shares are not included), `hashrate_estimate_blocks_per_hour` (blocks per hour over the sample), `block_time_seconds` and `reward_per_block`

### Node Methods

#### irondag_getNodeStatus
Returns a node summary.

**Parameters**: None

**Returns**: `Object` - `height`, `tx_count`, `peer_count`, `is_mining`

#### irondag_sendRawTransaction
Submits a transaction signed with a post-quantum key (ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s or SQIsign level III). Keys are generated and transactions signed on the client. The node checks the signature, the nonce and the balance, adds the transaction to its mempool and relays it to its peers, so any node can take it into a block.

**Parameters**:
- `transaction`: Object, the signed transaction. Field formats, the signed hash and an example are in the [wiki API reference](../wiki/API-Reference.md#irondag_sendrawtransaction).

**Returns**: `Object` - `{"hash": "0x..."}`, the transaction hash

`nonce` must equal the sender's confirmed nonce (`eth_getTransactionCount`), so an account has one transaction per block.

`gas_limit` must cover the transaction's intrinsic gas, by the Shanghai schedule (21,000, 4 per zero byte and 16 per non-zero byte of `data`, and 32,000 plus 2 per 32-byte word of init code for a contract creation), plus its signature scheme's surcharge. With EIP-1559 fields, `max_priority_fee_per_gas` may not exceed `max_fee_per_gas`. The mempool refuses a transaction that breaks either rule; blocks from other nodes are not held to them.

**Rate limit**: 100 transactions/minute per IP

### Address History

#### irondag_getAddressTransactions
Returns transactions for an address.

**Parameters**:
- `address`: String
- `limit`: Number (optional, default 50, at most 500)

Looks through the whole chain, newest first. A transaction is listed once, under the block it applied in; one that did not apply is left out.

**Returns**: `Object` - `address`, `total` (the number returned), `limit` and `transactions`, each with `hash`, `from`, `to`, `value`, `fee`, `nonce`, `block_number`, `block_hash`, `timestamp`, `status` and `direction` (`"incoming"` or `"outgoing"`). `status` is `"0x1"`, or `"0x0"` for a transaction that failed: its sender paid the fee, but `value` did not move

### MEV & Fairness Methods

#### irondag_getMevMetrics
Adds up what the node's MEV check found in its newest blocks.

**Parameters**:
- `blockCount`: Number of blocks (optional, default 10, at most 100)

**Returns**: `Object` - `blocks_analyzed`, `total_sandwich_attacks`, `total_backrun_attacks`, `total_frontrun_attacks`, `total_mev_value` (hex), `average_fairness_score`, `mev_detected`

The check looks at neighbouring transactions in a block that carry data and go to the same address:

- a sandwich is two of them by one sender with another sender's in between
- a back-run is one right behind another sender's, in the order this node first saw them
- a front-run is one right ahead of another sender's, although this node saw the other one first

These are patterns in the order, not proof of an attack. On a contract many people use, ordinary calls in the order they arrived count as back-runs. The value is the sum of the fees paid by the transactions that match, not the profit anyone made.

#### irondag_getBlockFairness
Returns the fairness metrics of one block. The order and age figures use the times this node first saw the transactions, so two nodes can give different answers. A transaction this node did not see before its block counts in neither.

**Parameters**:
- `blockHash`: String

**Returns**: `Object` - `block_hash`, `block_number`, `reordering_distance`, `sandwich_detections`, `backrun_detections`, `frontrun_detections`, `estimated_mev_value` (hex), `fairness_score`, `transaction_count`, `avg_transaction_age` (seconds from first seen to the block's time) and `fee_concentration`

#### irondag_getFairnessMetrics
The same as `irondag_getBlockFairness`, without `block_hash` and `block_number`.

**Parameters**:
- `blockHash`: String

#### irondag_getOrderingPolicy
Returns the order in which this node puts transactions into the blocks it mines.

The policy only orders the transactions of a block. Which ones get in goes by what they pay per unit of gas, whatever the policy. `"FIFO"` is the order in which this node first saw them, to the second; those seen in the same second stand best-paying first. Under every policy a sender's own transactions stay in nonce order.

**Parameters**: None

**Returns**: `Object` - `policy` (`"FIFO"`, `"Random"`, `"Fee-Based"`, `"Hybrid"` or `"Time-Weighted"`) and `description`

#### irondag_setOrderingPolicy
Sets that order for this node, until it restarts.

**Parameters**:
- `policy`: String (`"fifo"`, `"random"`, `"feebased"`, `"hybrid"` or `"timeweighted"`)

**Returns**: `Object` - `success` and `policy`

### Post-Quantum Account Methods

The node does not generate, store, export, import or sign with account keys. `irondag_generatePqAccount`, `irondag_exportPqKey`, `irondag_importPqKey` and `irondag_createPqTransaction` return error `-32601`. Generate keys and sign in the IronDAG desktop wallet, then submit with `irondag_sendRawTransaction`.

#### irondag_getPqAccountType
Returns the signature scheme of a transaction.

**Parameters**:
- `transactionHash`: String

**Returns**: `String` - The scheme's name, or `null` for an unknown transaction

### Multi-Signature Methods

Removed. `irondag_createMultisigTransaction`, `irondag_addMultisigSignature`, `irondag_getPendingMultisigTransactions` and `irondag_validateMultisigTransaction` return error -32601. Consensus refuses every transaction that carries multisig signatures until a post-quantum multisig design lands.

### Removed Methods

These were removed in December 2026 with the modules behind them, which the node never started: account abstraction (wallets, social recovery, batches), oracles (prices, randomness), stop-loss, recurring transactions, governance (node registry, longevity), reputation, the light client, parallel EVM and `irondag_getStateRootHistory`. They return `-32601` (method not found).

Network era 4 removed the privacy layer, the privacy pool, gas sponsorship and sharding, none of which a node build switched on. Their methods return `-32601` too: `irondag_createPrivateTransaction`, `irondag_verifyPrivacyProof`, `irondag_proveBalance`, `irondag_getPrivacyStats`, `irondag_getPoolInfo`, `irondag_getPoolDepositParams`, `irondag_poolWithdraw`, `irondag_isNullifierSpent`, `irondag_createGaslessTransaction`, `irondag_getSponsoredTransactions`, `irondag_registerSponsorPolicy`, `irondag_deregisterSponsorPolicy`, `irondag_getSponsorPolicy`, `irondag_getShardStats`, `irondag_getShardForAddress`, `irondag_getShardBlock`, `irondag_getShardTransactions`, `irondag_getShardBalance`, `irondag_getCrossShardTransaction` and `irondag_getCrossShardTransactions`.

Verkle state mode, which no node build switched on, is removed with `irondag_getStateRoot`, `irondag_getStateProof` and `irondag_verifyStateProof`. They return `-32601`.

### Snapshot Methods

All three need the API key. Snapshots live only in the `snapshots` folder of the node's data directory: the methods refuse a `directory` parameter, and `irondag_getSnapshotInfo` takes a bare file name, never a path.

#### irondag_createSnapshot
Saves the accounts, contract code and storage, and the last 100 blocks at the latest block.

**Parameters**: None

**Returns**: `Object` - `filename`, `path`, `blockNumber`, `blockHash`, `accountCount`, `blockCount`, `createdAt`

#### irondag_listSnapshots
Lists the snapshots in the snapshots folder, newest first.

**Parameters**: None

**Returns**: `Object` - `snapshots` (each with `filename` and metadata), `count`, `directory`

#### irondag_getSnapshotInfo
Returns one snapshot's metadata and its ten largest accounts.

**Parameters**:
- `{"filename": String}`: a file name from `irondag_listSnapshots`, such as `snapshot_block_12_time_1700000000.snapshot`. The older key `path` is accepted and held to the same rule.

**Returns**: `Object` - `metadata`, `topAccounts`, `storageEntryCount`

#### irondag_restoreSnapshot
Refused with error `-32000`: a node's state comes from executing blocks, so it can't be written from a snapshot. Sync from peers, or restore a copy of the data directory while the node is stopped.

### irondag_faucet
Disabled in every build. It returns error `-32601`: there is no faucet, and testnet IDAG comes from mining. The old faucet wrote balances directly, minting coins that other nodes never saw.

---

## Error Handling

### Standard JSON-RPC Error Codes

| Code | Message | Description |
|------|---------|-------------|
| -32700 | Parse error | Invalid JSON received |
| -32600 | Invalid Request | JSON is not a valid Request object |
| -32601 | Method not found | Method does not exist. The message is the one Ethereum nodes give, "the method X does not exist/is not available" |
| -32602 | Invalid params | Invalid method parameters |
| -32603 | Internal error | Internal JSON-RPC error |

### Application-Specific Error Codes

| Code | Message | Description |
|------|---------|-------------|
| 3 | execution reverted | From `eth_call` and `eth_estimateGas`: the contract reverted, and `data` holds what it returned |
| -32000 | Server error | Any failure without a code of its own, such as a wrong nonce, too low a balance, a failed contract call, a timeout, a reply over 10 MiB, or a node that is starting or busy. The message says which |
| -32001 | Unauthorized: Invalid or missing API key | Auth is on and `X-API-Key` is missing or wrong |
| -32003 | Address must be 20 bytes | An address of the wrong length |
| -32004 | IronDAG accepts only post-quantum signatures | From `eth_sendRawTransaction` and `eth_sendTransaction`, which cannot be used here |
| -32005 | Rate limit exceeded | Too many requests |
| -32006 | The node's database failed | The node is stopping, so it gives no answers from that database |
| -32007 | Block not found | From `eth_getLogs`; elsewhere a missing block is a `null` result, as is a missing transaction |

### Rate Limit Response

When rate limited, the server returns:

```json
{
  "jsonrpc": "2.0",
  "error": {
    "code": -32005,
    "message": "Rate limit exceeded"
  },
  "id": null
}
```

Transaction submission rate limit (100 `eth_sendRawTransaction` or `irondag_sendRawTransaction` calls per minute per IP by default, `--rpc-tx-submit-limit`):

```json
{
  "jsonrpc": "2.0",
  "error": {
    "code": -32005,
    "message": "Transaction submission rate limit exceeded"
  },
  "id": null
}
```

---

## gRPC API

In addition to JSON-RPC, IronDAG supports gRPC for high-performance binary communication.

### gRPC v1
- Listens on 127.0.0.1 only, at the RPC port plus 1000 (9546 by default)
- HTTP/2 with binary protobuf
- The methods listed below, except `GetStorageAt` and `GetBlocksBatch`

### gRPC v2 (Binary Optimized)
- Direct binary types (no hex encoding)
- Native uint64 fields
- Off unless the node runs with `--enable-grpc-v2`; listens on 127.0.0.1 only, at the RPC port plus 1001 (9547 by default)
- When the node has an API key, every v2 call needs it in the `x-api-key` metadata (v2 has no public methods)
- Amounts (`value`) are big-endian, up to 32 bytes
- `GetGasPrice` gives the same price as `eth_gasPrice`. Block gas used and a receipt's gas, cumulative gas and logs come from the stored receipts
- `SendRawTransaction` applies the pool's checks (post-quantum signature only) and passes an accepted transaction on to peers
- `EstimateGas` simulates a call to an address and adds a tenth to the gas it used before any refund; a transfer is 21,000, and a deployment gets 21,000 plus 16 per data byte plus 32,000. Every estimate then adds ML-DSA-87's 6,000 signature surcharge, as `eth_estimateGas` does

### gRPC Methods

- `GetBlockNumber`
- `GetBlockByNumber`
- `GetBlockByHash`
- `GetBalance`
- `GetTransactionCount`
- `SendRawTransaction`
- `GetTransactionByHash`
- `GetTransactionReceipt`
- `GetDagStats`
- `GetPeerCount`
- `GetGasPrice`
- `Call`
- `EstimateGas`
- `GetCode`
- `GetStorageAt`
- `GetBlocksBatch`
