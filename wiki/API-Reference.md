# API Reference

IronDAG implements an Ethereum-style JSON-RPC 2.0 API over HTTP on port 8546. Reads work with standard Ethereum tooling. Transactions must carry a post-quantum signature, so Ethereum wallets cannot send them (see [Sending Transactions](#sending-transactions)).

The public testnet answers the methods that need no key at `https://explorer.irondag.io/rpc`. The examples assume a node running on your own machine.

---

## Connection

### HTTP

```
http://localhost:8546
```

Send JSON-RPC requests as `POST` with `Content-Type: application/json` and a `Content-Length` header. Any other content type gets HTTP 415, a method other than `POST`, `GET` and `OPTIONS` gets 405, and a `GET` to a path not listed below gets 404. A node listening on a loopback address answers only requests whose `Host` is `localhost` or a loopback address (403 otherwise), so a web page cannot reach it through a DNS name that points to this machine. A JSON array of up to 100 requests is accepted as a batch; an empty batch or a larger one gets a single `-32600` error. A malformed call in a batch gets its own error, and the other calls are answered.

| Setting | Default | Flag |
|---------|---------|------|
| JSON-RPC port | 8546 | `--rpc-port <PORT>` |
| Listen address | `127.0.0.1` | `--rpc-bind <IP>` (or `rpc_bind` in the TOML config) |
| HTTPS | Off | `--tls-cert <PATH>` and `--tls-key <PATH>` (both required, no `..` in either; `tls_cert` and `tls_key` in the TOML config) |
| Allowed CORS origins | `http://localhost:3000`, `http://localhost:8080`, `http://127.0.0.1:3000`, `http://127.0.0.1:8080` | `--cors-origin <ORIGIN>` (repeatable, adds to the defaults; `*` allows any origin) |

The JSON-RPC server listens on localhost only unless `--rpc-bind` names another address. On a non-loopback address without TLS the node logs a warning at startup; `--disable-tls-warning` silences it when the node sits behind a TLS reverse proxy. If port 8546 is already in use, or the TLS files cannot be read, the node does not start and says why in its log and in `node.err`.

Request limits:

| Limit | Value |
|-------|-------|
| Request body | 1 MiB with the API key, 64 KiB without it (larger `Content-Length` gets HTTP 413) |
| Time to send headers / body, and to take the reply | 10 s / 30 s (10 s without the API key), 60 s |
| TLS handshake | 10 s |
| Open connections | 256 in all, 16 per address (an IPv6 /64 counts as one address; loopback is not counted); more are closed on accept |
| Requests per IP | 1000 per minute, burst 50 (`--rpc-rate-limit`, `--rpc-burst-size`) |
| `eth_sendRawTransaction` and `irondag_sendRawTransaction` per IP | 100 per minute, burst 20 or one second's worth if more (`--rpc-tx-submit-limit`) |
| Processing time per request | 15 s for reads, 30 s for other methods |
| Response size | 10 MiB |

### HTTP Endpoints

| Path | Description |
|------|-------------|
| `GET /health` | Returns `{"status":"healthy","timestamp":...}` |
| `GET /ready` | Readiness check. Returns HTTP 503 until the node has finished starting |
| `GET /metrics` | Prometheus metrics. Needs the API key when the node has one, as `X-API-Key` or `Authorization: Bearer <key>`. A wrong key counts against the rate limit |

Until the node is ready, JSON-RPC calls get HTTP 503 with error `-32000` "Node is initializing, please try again in a few seconds".

### Chain ID

```
11569 (0x2d31)
```

Set with `--chain-id <N>`. Every transaction must include this chain ID; transactions without one, or with a different one, are rejected.

---

## Authentication

Authentication is on by default. At startup the node generates a random API key and prints it to stdout. That key changes on every restart unless you set a static one.

| Option | Effect |
|--------|--------|
| `--rpc-api-key <KEY>` or `IRONDAG_API_KEY` env var | Use a static API key of at least 32 characters |
| `--rpc-no-auth` | Disable authentication (local development only; refused with a non-loopback `--rpc-bind`) |

Send the key in the `X-API-Key` HTTP header. The node matches the header name only as `X-API-Key` or `x-api-key`, and does not accept the key inside `params`.

These methods are public and never need a key:

- `eth_blockNumber`
- `eth_chainId`
- `eth_syncing`
- `net_version`
- `net_peerCount`
- `web3_clientVersion`
- `eth_getBlockByNumber`
- `eth_getBlockByHash`
- `eth_getTransactionByHash`
- `eth_getTransactionReceipt`
- `eth_getBalance`
- `eth_getTransactionCount`
- `irondag_getDagStats`
- `irondag_getTps`
- `irondag_getBlocksByStream`
- `irondag_getStreamCounts`
- `irondag_getNetworkHealth`
- `irondag_getAddressTransactions`

Every other method returns error `-32001` "Unauthorized: Invalid or missing API key" when auth is on and the key is missing or wrong.

### Rate Limits

Requests are rate limited per client IP with a token bucket. Each request in a batch counts separately, and so does a request refused for its API key. A body that is not a JSON-RPC request or batch counts as one request, and so does a batch of more than 100.

| Flag | Default |
|------|---------|
| `--rpc-rate-limit <N>` | 1000 requests per minute per IP (max 100000) |
| `--rpc-burst-size <N>` | 50 (max 10000) |
| `--rpc-tx-submit-limit <N>` | 100 raw transaction submissions per minute per IP (max 100000). Submissions also count toward `--rpc-rate-limit`. |
| `--rpc-trusted-proxy <IP>` | None. The address of a reverse proxy in front of the node. On connections from it, the limits count the client named in `X-Real-IP`, not the proxy. The proxy must set that header itself, so a client cannot choose it. The limit of 16 open connections per address does not apply to the proxy, so limit each client's connections there. |

Over the limit, the node returns error `-32005` "Rate limit exceeded". `/metrics`, and a request over 64 KB sent with an API key, get HTTP status `429` instead.

---

## Standard Ethereum Methods

The block parameter on `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` and `eth_call` is accepted but ignored: these methods always read the latest state.

### eth_chainId

Returns the chain ID as lowercase hex.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_chainId",
  "params": [],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x2d31"
}
```

---

### eth_blockNumber

Returns the current block number.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_blockNumber",
  "params": [],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x10"
}
```

---

### eth_getBalance

Returns the balance of an address in base units (1 IDAG = 10^18 base units).

**Parameters:**
1. `address` - 20-byte address
2. `block` - Ignored (latest state is returned)

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getBalance",
  "params": ["0x742d35Cc6634C0532925a3b844Bc9e7595f8dE1B", "latest"],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x56bc75e2d63100000"
}
```

---

### eth_getTransactionCount

Returns the nonce of an address.

**Parameters:**
1. `address` - 20-byte address
2. `block` - Ignored (latest state is returned)

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getTransactionCount",
  "params": ["0x742d35Cc6634C0532925a3b844Bc9e7595f8dE1B", "latest"],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x5"
}
```

---

### eth_sendRawTransaction and eth_sendTransaction

**Not usable on IronDAG.** `eth_sendRawTransaction` takes a transaction signed with ECDSA, and consensus accepts only post-quantum signatures. `eth_sendTransaction` asks the node to sign, and the node holds no keys. Both answer at once with error `-32004` and the message "IronDAG accepts only post-quantum signatures: sign with an IronDAG wallet and send the transaction with irondag_sendRawTransaction". Use [`irondag_sendRawTransaction`](#irondag_sendrawtransaction).

---

### eth_call

Executes a read-only contract call against the latest state.

**Parameters:**
1. `transaction` - Call object (`from`, `to`, `value`, `data` or `input`, `gas`; quantities as hex strings). Without `gas` the call may use 30,000,000, what a block allows
2. `block` - Ignored

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_call",
  "params": [{
    "from": "0x742d35Cc6634C0532925a3b844Bc9e7595f8dE1B",
    "to": "0x1234567890123456789012345678901234567890",
    "data": "0x2e64cec1"
  }, "latest"],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x0000000000000000000000000000000000000000000000000000000000000064"
}
```

If the contract reverts, the error is code `3` "execution reverted", with the bytes the contract returned in `data`. Any other failure is `-32000` "Contract call failed: ...".

---

### eth_getCode

Returns contract bytecode, or `0x` if there is none.

**Parameters:**
1. `address` - Contract address
2. `block` - Ignored

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getCode",
  "params": ["0x1234567890123456789012345678901234567890", "latest"],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x6080604052..."
}
```

---

### eth_getStorageAt

Returns contract storage at a slot.

**Parameters:**
1. `address` - Contract address
2. `slot` - Storage slot (hex, up to 32 bytes)
3. `block` - Ignored

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getStorageAt",
  "params": [
    "0x1234567890123456789012345678901234567890",
    "0x0",
    "latest"
  ],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x0000000000000000000000000000000000000000000000000000000000000064"
}
```

---

### eth_getBlockByNumber

Returns a block by number, or `null` if it does not exist.

**Parameters:**
1. `block` - Hex block number, `"latest"`, `"pending"`, `"finalized"` or `"safe"`. `"finalized"` and `"safe"` are the same block: 200 blocks below the newest this node applied, too deep for it to undo. Final for this node, probabilistic for the network (see `docs/RPC_API_REFERENCE.md`, Block tags)
2. `fullTransactions` - Ignored. `transactions` always holds transaction hashes

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getBlockByNumber",
  "params": ["latest", false],
  "id": 1
}
```

**Response (abridged):**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "number": "0x10",
    "hash": "0x...",
    "parentHash": "0x...",
    "parentHashes": ["0x...", "0x..."],
    "streamType": "A",
    "miner": "0x...",
    "difficulty": "0x4d2",
    "totalDifficulty": "0x1e8f4a0",
    "cumulativeWork": "0x1e8f4a0",
    "baseFeePerGas": "0x3b9aca00",
    "gasUsed": "0x5208",
    "timestamp": "0x...",
    "transactions": ["0x..."],
    "transactionCount": 1
  }
}
```

IronDAG-specific fields:

- `parentHashes` lists every DAG parent. `parentHash` is the first of them.
- `streamType` is `"A"`, `"B"` or `"C"`.
- `cumulativeWork` is the work the block header commits: the work of the block and its whole past, with Stream B difficulty weighted by 1,000,000. It is a hex string and can exceed 64 bits. Nodes rank tips by it.

Fields to treat with care:

- `difficulty` is the block's own difficulty. `totalDifficulty` is the same value as `cumulativeWork`.
- `miner` is the block's coinbase: the address every node pays the block reward and fee share to.
- `stateRoot` is what the header commits: the state its selected parent left. `receiptsRoot` is zero, because blocks commit no receipts.
- `transactionsRoot` is the Merkle root of the transaction hashes, not an Ethereum trie root.
- `gasUsed` is the sum of the receipts' `gasUsed`, without transactions that ran in a parallel block instead.

---

### eth_getBlockByHash

Returns a block by hash, in the same shape as `eth_getBlockByNumber`, or `null`.

**Parameters:**
1. `hash` - Block hash
2. `fullTransactions` - Ignored

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getBlockByHash",
  "params": ["0x...", false],
  "id": 1
}
```

---

### eth_getTransactionByHash

Returns a transaction, or `null` if it is not in a block.

**Parameters:**
1. `hash` - Transaction hash

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getTransactionByHash",
  "params": ["0x..."],
  "id": 1
}
```

The result includes `hash`, `from`, `to`, `value`, `gas`, `gasPrice`, `nonce`, `blockHash`, `blockNumber`, `transactionIndex` and `input`. `to` is `null` for a transaction that creates a contract. `gasPrice` is the price per unit of gas: the transaction's total fee divided by `gas`, rounded down.

---

### eth_getTransactionReceipt

Returns a transaction receipt.

**Parameters:**
1. `hash` - Transaction hash

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getTransactionReceipt",
  "params": ["0x..."],
  "id": 1
}
```

**Response (abridged):**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "transactionHash": "0x...",
    "transactionIndex": "0x0",
    "blockNumber": "0x10",
    "blockHash": "0x...",
    "from": "0x...",
    "to": "0x...",
    "status": "0x1",
    "gasUsed": "0x5208",
    "cumulativeGasUsed": "0x5208",
    "effectiveGasPrice": "0x3b9aca0a",
    "contractAddress": null,
    "logs": []
  }
}
```

---

### eth_getLogs

Finds contract events by block range, contract address and topics, at most 10,000 block numbers a call. It needs the API key. Limits, and how to follow new events when blocks merge late, are in the [RPC API reference](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/RPC_API_REFERENCE.md#eth_getlogs).

**Parameters:**
1. `filter` - Object with optional `fromBlock`, `toBlock`, `blockHash`, `address` and `topics`

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_getLogs",
  "params": [{ "fromBlock": "0x10", "toBlock": "latest", "address": "0x..." }],
  "id": 1
}
```

---

### eth_estimateGas

Estimates gas for a transaction. A plain transfer gets `0x6978` (27,000): 21,000 plus 6,000 for checking an ML-DSA-87 signature. With `data` (or `input`) the node simulates the call in the EVM, and a call that reverts gets the same error as from `eth_call`.

**Parameters:**
1. `transaction` - Transaction object

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_estimateGas",
  "params": [{
    "from": "0x742d35Cc6634C0532925a3b844Bc9e7595f8dE1B",
    "to": "0x1234567890123456789012345678901234567890",
    "value": "0x1"
  }],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x6978"
}
```

---

### eth_gasPrice

Returns the latest block's base fee plus a fixed 0.1 Gwei priority fee. At the initial base fee of 1 Gwei this is `0x4190ab00`.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "eth_gasPrice",
  "params": [],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x4190ab00"
}
```

---

### Other Standard Methods

| Method | Behavior |
|--------|----------|
| `eth_syncing` | `false`, or while the node catches up from a peer an object with `startingBlock`, `currentBlock` and `highestBlock` |
| `eth_maxPriorityFeePerGas` | Always returns `0x5f5e100` (0.1 Gwei) |
| `eth_feeHistory` | Base fees and gas-used ratios for the last 10 blocks. Parameters are ignored |
| `eth_getBlockTransactionCountByNumber` | Number of transactions in a block |
| `web3_clientVersion` | The node's name and version, `irondag/v1.0.0`. web3.py's `is_connected()` calls it |

---

## Network Methods

### net_version

Returns the chain ID as a decimal string.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "net_version",
  "params": [],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "11569"
}
```

---

### net_peerCount

Returns the number of connected peers.

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x5"
}
```

---

## Sending Transactions

### irondag_sendRawTransaction

Submits a transaction signed with ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s or SQIsign level III. Keys are generated and transactions are signed on the client (for example, the IronDAG desktop wallet). The node never holds account secrets. The node adds an accepted transaction to its mempool and relays it to its peers, so any node can take it into a block.

**Parameters:**
1. `transaction` - Signed transaction object

| Field | Format |
|-------|--------|
| `from`, `to` | `0x`-prefixed 20-byte address |
| `value`, `fee` | JSON number in base units |
| `nonce`, `gas_limit`, `chain_id` | JSON number. `chain_id` must be 11569 |
| `data` | Array of byte values |
| `hash` | `0x`-prefixed 32-byte transaction hash that was signed |
| `signature`, `public_key` | Empty arrays (classical signature fields, unused) |
| `pq_signature` | `{"account_type": "MlDsa87", "Dilithium3", "SphincsPlus" or "SqiSign3", "signature": [...], "public_key": [...]}` |

`Dilithium3` means ML-DSA-65 and `SphincsPlus` means SLH-DSA-SHA2-192s; the names are kept for wire compatibility. `SqiSign3` is SQIsign level III (round 3), opt-in, from Fork 3. `MlDsa87` is ML-DSA-87, from era 4.

**Signature gas:** the 21,000-gas base pays for one ML-DSA-65 check. Other schemes pay a surcharge on top of the gas they use, and `gas_limit` must be at least 21,000 plus it: SLH-DSA-SHA2-192s 54,000 (a plain transfer declares 75,000), SQIsign level III 790,000 (811,000), ML-DSA-87 6,000 (27,000). `fee` must still cover the base fee times `gas_limit`.

**Transaction hash (v2):** `hash` is Keccak-256 of the bytes below, and the signature signs it. Integers are little-endian at the width shown. The flag byte sets bit 0 to 3 for each optional field present, and those fields follow in that order; a plain transfer has flag byte 0. Bits 4 to 7 are always 0 (bit 4 marked a gas sponsor until sponsorship was removed in network era 4).

```
"IronDAG-tx" || 0x02 || chain_id u64 || from || to || value u128 || fee u128
  || nonce u64 || gas_limit u64 || data_len u32 || data || flags u8
  || [max_fee_per_gas u128] || [max_priority_fee_per_gas u128]
  || [execute_at_block u64] || [execute_at_timestamp u64]
```

Test vectors: `irondag-blockchain/src/blockchain/testdata/tx_hash_v2_vectors.json`.

**Amounts:** a JSON number holds at most a u64, 18446744073709551615 base units (about 18.4 IDAG). For more, send `value` or `fee` as a string, `"0x"` hex or decimal, which the node reads as a u128. The desktop wallet sends a number when the amount fits and a hex string when it doesn't. Nodes older than this change read numbers only.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "irondag_sendRawTransaction",
  "params": [{
    "from": "0x...",
    "to": "0x...",
    "value": 1000000000000000000,
    "fee": 21000000000000,
    "nonce": 0,
    "data": [],
    "gas_limit": 21000,
    "hash": "0x...",
    "signature": [],
    "public_key": [],
    "pq_signature": {
      "account_type": "Dilithium3",
      "signature": [...],
      "public_key": [...]
    },
    "chain_id": 11569
  }],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": { "hash": "0x..." }
}
```

Common errors: `-32000` "Invalid nonce: expected N, got M" or "Insufficient balance", and `-32603` "Failed to add transaction: ..." when mempool admission rejects it (invalid signature, wrong chain ID, fee below the base fee, duplicate). The signature is checked once, by the mempool, after the nonce and balance.

---

## IronDAG-Specific Methods

### irondag_getDagStats

Returns DAG statistics. Public. Results are cached for up to 10 seconds.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "method": "irondag_getDagStats",
  "params": [],
  "id": 1
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "total_blocks": 1000,
    "blue_blocks": 990,
    "red_blocks": 10,
    "total_transactions": 250,
    "total_size_bytes": 512000,
    "avg_block_size": 512,
    "avg_txs_per_block": 0.25,
    "coins_issued": "0x88b60bcf089a3b80000"
  }
}
```

`coins_issued` is in base units, hex: the genesis allocations plus the rewards of every blue block, burned coins included. It is the count the supply cap uses (SPEC RWD-5).

---

### irondag_getNetworkHealth

Returns what peers have done to this node since it started, for the [adversarial testnet program](../docs/testnet/ADVERSARIAL.md): blocks refused by reason, orphans, reorgs and peers. Public, and it contains no peer addresses. Every total starts at zero when the node starts, at `node_started_at` (Unix seconds).

Refusal reasons: `pow_stream_a`, `pow_stream_b` (wrong proof of work or difficulty), `stream_b_unchecked` (a Stream B block dropped before checking: the sender's verification budget was spent or the Stream B pool was full), `signature`, `parents`, `timestamp`, `size`, `commitment` (transaction root, cumulative work or state root), `reorg_too_deep`, `rules_version` (made under other consensus rules than its block number requires: one of the two nodes is outdated) and `other`.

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

---

### irondag_getStreamCounts

Returns the number of blocks mined on each stream. Public.

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": { "A": 2500, "B": 1200, "C": 0 }
}
```

---

### irondag_getBlocksByStream

Returns the most recent blocks of one stream, newest first, in the `eth_getBlockByNumber` shape. Public.

**Parameters:**
1. `stream` - `"A"`, `"B"` or `"C"` (default `"A"`)
2. `count` - Number of blocks, at most 25 (default 10)

---

### irondag_getTps

Returns transactions per second over a time window, as a decimal string such as `"1.25"`. A transaction that parallel blocks share counts once. Public.

**Parameters:**
1. `seconds` - Window length (number or hex string, default 60, at most 3600)

---

### irondag_getMiningStatus

Returns whether the node is mining, the pending transaction count, and each stream's block time, transaction cap and reward.

**Response (abridged):**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "is_mining": true,
    "pending_txs": 3,
    "streams": {
      "streamA": { "block_time_ms": ..., "max_txs": ..., "reward": "0x..." },
      "streamB": { "block_time_ms": ..., "max_txs": ..., "reward": "0x..." },
      "streamC": { "block_time_ms": ..., "max_txs": ..., "reward": "0x..." }
    }
  }
}
```

---

### irondag_getNodeStatus

Returns a node summary.

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "height": 1000,
    "tx_count": 250,
    "peer_count": 5,
    "is_mining": true
  }
}
```

---

### More Methods

All of these need the API key except `irondag_getAddressTransactions`. Parameters and results are in the [RPC API reference](../docs/RPC_API_REFERENCE.md).

| Method | What it does |
|--------|--------------|
| [`irondag_getBlueScore`](../docs/RPC_API_REFERENCE.md#irondag_getbluescore) | Blue score of a block |
| [`irondag_getAddressTransactions`](../docs/RPC_API_REFERENCE.md#irondag_getaddresstransactions) | Transactions to and from an address, newest first |
| [`irondag_getPqAccountType`](../docs/RPC_API_REFERENCE.md#irondag_getpqaccounttype) | Signature scheme of a transaction |
| [`irondag_startMining`](../docs/RPC_API_REFERENCE.md#irondag_startmining) | Starts mining |
| [`irondag_stopMining`](../docs/RPC_API_REFERENCE.md#irondag_stopmining) | Stops mining |
| [`irondag_getMiningDashboard`](../docs/RPC_API_REFERENCE.md#irondag_getminingdashboard) | Blocks mined and earnings per stream over the last 100 blocks |
| [`irondag_getOrderingPolicy`](../docs/RPC_API_REFERENCE.md#irondag_getorderingpolicy) | Order in which this node puts transactions into its blocks |
| [`irondag_setOrderingPolicy`](../docs/RPC_API_REFERENCE.md#irondag_setorderingpolicy) | Sets that order until the node restarts |
| [`irondag_getBlockFairness`](../docs/RPC_API_REFERENCE.md#irondag_getblockfairness) | Fairness metrics of one block, with its hash and number |
| [`irondag_getFairnessMetrics`](../docs/RPC_API_REFERENCE.md#irondag_getfairnessmetrics) | The same metrics without the hash and number |
| [`irondag_getMevMetrics`](../docs/RPC_API_REFERENCE.md#irondag_getmevmetrics) | MEV patterns found in the newest blocks |
| [`irondag_createSnapshot`](../docs/RPC_API_REFERENCE.md#irondag_createsnapshot) | Saves the state and the last 100 blocks to a file |
| [`irondag_listSnapshots`](../docs/RPC_API_REFERENCE.md#irondag_listsnapshots) | Lists the saved snapshots |
| [`irondag_getSnapshotInfo`](../docs/RPC_API_REFERENCE.md#irondag_getsnapshotinfo) | Details of one snapshot |

---

### Disabled Methods

These methods still exist but always return error `-32601`:

| Method | Error message | Reason |
|--------|---------------|--------|
| `irondag_faucet` | "Faucet minting is disabled. There is no faucet: testnet IDAG comes from mining" | The old faucet wrote balances directly, minting coins outside consensus that other nodes never saw |
| `irondag_generatePqAccount`, `irondag_exportPqKey`, `irondag_importPqKey`, `irondag_createPqTransaction` | "Keys are generated and transactions signed client-side (IronDAG desktop wallet); submit signed transactions with irondag_sendRawTransaction" | The node never holds account secrets. Key generation discarded the secret (funds sent to the address were lost), and signing would have needed user keys on the node |
| `irondag_createMultisigTransaction`, `irondag_addMultisigSignature`, `irondag_getPendingMultisigTransactions`, `irondag_validateMultisigTransaction` | "Multisig is not supported pending a post-quantum design" | Blocks can't contain a transaction with multisig signatures |

---

## Error Codes

| Code | Message | Description |
|------|---------|-------------|
| -32700 | Parse error | Invalid JSON or empty body |
| -32600 | Invalid Request | A call has no `jsonrpc` or `method`, or one of the wrong type, or `jsonrpc` is not `"2.0"`; the message says what is wrong. Also an empty batch and one of more than 100 requests |
| -32601 | Method not found | Unknown method, or a disabled method |
| -32602 | Invalid params | Missing or malformed parameters |
| -32603 | Internal error | For example "Failed to add transaction: ..." or "EVM is not enabled" |
| 3 | execution reverted | A contract reverted in `eth_call` or `eth_estimateGas`; `data` holds what it returned |
| -32000 | Server error | Invalid nonce, insufficient balance, failed contract call, node still initializing, or "Node busy (mining in progress), please retry" |
| -32001 | Unauthorized: Invalid or missing API key | Auth is on and `X-API-Key` is missing or wrong |
| -32003 | Address must be 20 bytes | An address of the wrong length |
| -32004 | IronDAG accepts only post-quantum signatures | From `eth_sendRawTransaction` and `eth_sendTransaction` |
| -32005 | Rate limit exceeded | Per-IP rate limit hit |
| -32006 | The node's database failed | The node is stopping |
| -32007 | Block not found | From `eth_getLogs`; elsewhere a missing block or transaction is a `null` result |

---

## gRPC

The node also serves gRPC (tonic 0.12, HTTP/2, protobuf). Both servers bind to `127.0.0.1` only. The definitions are in `irondag-blockchain/proto/`.

| Service | Port | Enabled | Auth |
|---------|------|---------|------|
| `irondag.rpc.BlockchainService` (`rpc.proto`) | RPC port + 1000 (9546 by default) | Always | Same API key, sent as `x-api-key` metadata, and the same rate limit |
| `irondag.rpc.v2.BlockchainServiceV2` (`rpc_v2.proto`) | RPC port + 1001 (9547 by default) | Only with `--enable-grpc-v2` (experimental) | Same API key; no method is public |

v1 forwards each call to the matching JSON-RPC method, so its `SendRawTransaction` goes through `eth_sendRawTransaction` and cannot submit transactions. v2 `SendRawTransaction` takes the JSON-encoded signed transaction as bytes. v2 adds `GetStorageAt` and `GetBlocksBatch` (at most 100 blocks per call).

---

## MetaMask Configuration

MetaMask is read-only on IronDAG. It signs with ECDSA, which consensus rejects, so it can show balances but cannot send transactions.

MetaMask cannot send an `X-API-Key` header. Start the node with `--rpc-no-auth` to use it, and only on a node that is not reachable from other machines.

### Network Settings

| Setting | Value |
|---------|-------|
| Network Name | IronDAG Testnet |
| RPC URL | http://localhost:8546 |
| Chain ID | 11569 |
| Currency Symbol | IDAG |

---

## Code Examples

Replace `YOUR_API_KEY` with the key the node printed at startup, or with your `--rpc-api-key` value.

### JavaScript (ethers.js v6)

```javascript
const { ethers } = require('ethers');

const req = new ethers.FetchRequest('http://localhost:8546');
req.setHeader('X-API-Key', 'YOUR_API_KEY');
const provider = new ethers.JsonRpcProvider(req, 11569, { staticNetwork: true });

// Get balance
const balance = await provider.getBalance('0x742d35Cc6634C0532925a3b844Bc9e7595f8dE1B');
console.log('Balance:', ethers.formatEther(balance));

// Get block number
const blockNumber = await provider.getBlockNumber();
console.log('Block:', blockNumber);
```

Do not use `ethers.Wallet` to send transactions. It signs with ECDSA and the node will reject the transaction.

### Python (web3.py)

```python
from web3 import Web3

w3 = Web3(Web3.HTTPProvider(
    'http://localhost:8546',
    request_kwargs={'headers': {'X-API-Key': 'YOUR_API_KEY'}},
))

# Get balance
balance = w3.eth.get_balance('0x742d35Cc6634C0532925a3b844Bc9e7595f8dE1B')
print(f'Balance: {w3.from_wei(balance, "ether")} IDAG')

# Get block number
block = w3.eth.block_number
print(f'Block: {block}')
```

### curl

```bash
# Public method, no key needed
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'

# Authenticated method
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"jsonrpc":"2.0","method":"irondag_getNodeStatus","params":[],"id":1}'
```

---

## Next Steps

- [Getting Started](Getting-Started) - Setup guide
- [Architecture Overview](Architecture-Overview) - System design
- [Module Reference](Module-Reference) - Module documentation
