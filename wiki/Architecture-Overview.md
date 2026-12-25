# Architecture Overview

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              IronDAG Node                               │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌────────────┐   │
│  │  JSON-RPC    │  │  gRPC v1/v2  │  │  P2P (QUIC)  │  │  Metrics   │   │
│  │  Server      │  │  127.0.0.1   │  │  + hybrid KEM│  │  /metrics  │   │
│  │  (8546)      │  │  (9546/9547) │  │  (8080/udp)  │  │  on 8546   │   │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └────────────┘   │
│         │                 │                 │                           │
│         └─────────────────┴─────────────────┘                           │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │                Transaction Pools (MiningManager)                  │  │
│  │  - One pool per stream (A/B/C), 100,000 transactions max          │  │
│  │  - Ordering policy (FIFO by default; fee-based and others)        │  │
│  │  - EIP-1559 base fee                                              │  │
│  └────────────────────────┬──────────────────────────────────────────┘  │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │                     BraidCore Mining                              │  │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐     │  │
│  │  │  Stream A    │  │  Stream B    │  │  Stream C            │     │  │
│  │  │  Blake3, 10s │  │  Argon2d,    │  │  removed; blocks     │     │  │
│  │  │              │  │  64 MiB, 5s  │  │  are refused         │     │  │
│  │  └──────┬───────┘  └──────┬───────┘  └──────────────────────┘     │  │
│  │         └─────────────────┘                                       │  │
│  │  Header signed by the miner's ML-DSA-87 key                       │  │
│  └────────────────────────┬──────────────────────────────────────────┘  │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │                     GhostDAG Consensus                            │  │
│  │  - Blue/Red block classification (k-cluster, k = 24, era 4)       │  │
│  │  - Block ordering by cumulative work (blue work)                  │  │
│  │  - Hybrid storage (1,000-block hot cache + sled)                  │  │
│  └────────────────────────┬──────────────────────────────────────────┘  │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │                      Blockchain Core                              │  │
│  │  - Block validation (PoW, difficulty, PQ header signature)        │  │
│  │  - Transaction processing (PQ signatures required)                │  │
│  │  - State management (DashMap cache in front of sled)              │  │
│  └────────────────────────┬──────────────────────────────────────────┘  │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │              EVM Executor (SputnikVM 0.41, Shanghai config)       │  │
│  │  - Contract deployment                                            │  │
│  │  - Contract calls                                                 │  │
│  │  - Storage management                                             │  │
│  └────────────────────────┬──────────────────────────────────────────┘  │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │                   Persistent Storage (sled)                       │  │
│  │  - Blocks        - Balances        - Contract code (zstd)         │  │
│  │  - Transactions  - Nonces          - Contract storage             │  │
│  └───────────────────────────────────────────────────────────────────┘  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Component Relationships

### Core Data Flow

```
Transaction → Pool → Mining → Block → Consensus → Blockchain → Storage
                                ↓
                              EVM
                                ↓
                           State Changes
```

### Module Dependencies

```
                    ┌──────────────┐
                    │     lib      │
                    └──────┬───────┘
                           │
    ┌──────────────────────┼──────────────────────┐
    │                      │                      │
    ▼                      ▼                      ▼
┌────────┐          ┌──────────┐           ┌──────────┐
│ types  │          │  error   │           │  config  │
└────┬───┘          └────┬─────┘           └────┬─────┘
     │                   │                      │
     └───────────────────┴──────────────────────┘
                         │
     ┌───────────────┬───┴───────────┬───────────────┐
     │               │               │               │
     ▼               ▼               ▼               ▼
┌─────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│ storage │    │blockchain│    │   pow    │    │   pqc    │
└────┬────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
     │              │               │               │
     └──────────────┴───────┬───────┴───────────────┘
                            │
              ┌─────────────┼─────────────┐
              │             │             │
              ▼             ▼             ▼
         ┌────────┐    ┌─────────┐    ┌────────┐
         │  evm   │    │consensus│    │ mining │
         └────────┘    └─────────┘    └────────┘
                            │
              ┌─────────────┼─────────────┐
              │             │             │
              ▼             ▼             ▼
         ┌────────┐    ┌─────────┐    ┌────────┐
         │security│    │ network │    │  rpc   │
         └────────┘    └─────────┘    └────────┘
```

---

## Consensus Rules

These rules are enforced on every block received from a peer (`validate_block_enhanced` in `src/blockchain/mod.rs`):

- **Proof of work.** Stream A blocks hash with Blake3 (10 s target), Stream B blocks with Argon2d, 64 MiB per hash (5 s target). Stream C blocks have no proof of work; the node does not mine them and refuses them on every path.
- **Difficulty.** `difficulty` is the expected number of hashes: the target is `(2^256 - 1) / difficulty`. The required value is a linearly weighted moving average (LWMA) over the 61 most recent same-stream blocks in the block's own ancestry (`Blockchain::expected_difficulty`, `pow::lwma_next_difficulty`). Miners cannot choose it; a block declaring any other value is rejected.
- **Header signature.** Every non-genesis block must carry the miner's post-quantum signature over the header (ML-DSA-87 only; any other scheme is refused by name, `validate_pq_signature`), and the signing key must hash to the header's `miner_key_hash`, which the proof-of-work hash covers.
- **Transaction root.** The Merkle root is domain separated (interior nodes and the root use distinct prefixes, odd nodes are carried up without duplication) and commits to the leaf count (`pow::calculate_transactions_root`). From Fork 3 the proof of work covers the hash of two such roots, one over transaction hashes and one over transaction witnesses (signatures and keys, `Transaction::witness_hash`), so a block fixes every signature byte (`pow::transactions_commitment`).
- **Transaction signatures.** Consensus accepts only post-quantum signatures (ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s, or from Fork 3 the opt-in SQIsign level III). ECDSA and Ed25519 verification code remains, but transactions signed only with them are rejected. Only test builds can allow them (`set_allow_classical_signatures` exists under `cfg(test)` and the `test-support` feature, not in node builds).

Open design items are tracked in [POST_QUANTUM_THREAT_MODEL.md](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/POST_QUANTUM_THREAT_MODEL.md): sync fetching competing branches (rest of D8), the remaining DAG-order execution items (D3b-4; blocks already execute atomically in the best tip's order and switch branch by undo, D3a to D3b-3) and authenticated hybrid P2P (D5).

---

## Concurrency Model

### Fine-Grained Locking

The blockchain uses a fine-grained locking strategy to maximize concurrency:

| Data | Lock Type | Purpose |
|------|-----------|---------|
| Blocks | `tokio::sync::RwLock` | Coordinated block updates |
| Accounts | `DashMap` | Lock-free concurrent reads (cache in front of sled) |
| Block Height | `AtomicU64` | Lock-free height queries |
| GhostDAG | `Arc<RwLock<GhostDAG>>` | Shared with `MiningManager` for parent selection; hot cache + disk |

### Lock-Free Operations

```rust
// Account balance reads take no lock. With a database attached, sled is the
// source of truth and the DashMap is refreshed from it.
pub fn get_balance<A: Into<Address>>(&self, address: A) -> u128 {
    // sled → DashMap cache → 0
}

// Block height is atomic (no lock needed)
pub fn latest_block_number(&self) -> u64 {
    self.cached_latest_block_number.load(Ordering::Acquire)
}
```

---

## Storage Architecture

### Hybrid Storage Model

```
┌─────────────────────────────────────────────────────┐
│                   Hot Cache (RAM)                   │
│  - Recent 1,000 DAG blocks (HybridDagStorage)       │
│  - Account cache (DashMap)                          │
│  - Pending transactions (per-stream pools)          │
├─────────────────────────────────────────────────────┤
│                 Cold Storage (sled)                 │
│  - Blocks checkpointed after 100 confirmations      │
│  - Balances, nonces, receipts                       │
│  - Contract code (zstd above 512 bytes) and storage │
└─────────────────────────────────────────────────────┘
```

### Database Keys

Keys are binary: `[STORAGE_VERSION = 1][type byte][entity key]` (`storage::key_prefix`).

| Type byte | Data Type | Entity key |
|-----------|-----------|------------|
| `0x01` | Account balance | 20-byte address |
| `0x02` | Account nonce | 20-byte address |
| `0x03` | Contract bytecode | 20-byte address |
| `0x04` | Contract storage | address + 32-byte slot |
| `0x05` / `0x06` | DAG children / parents | 32-byte block hash |
| `0x07` | Block, after its pieces | 32-byte block hash |
| `0x08` | Block height index | 8-byte height |
| `0x09` | Transaction | 32-byte tx hash |
| `0x0C` | Receipt | 32-byte tx hash |
| `0x0D` | Block undo record | 32-byte block hash |
| `0x13` | Public key left out of stored blocks | 20-byte sender address, or 32-byte `miner_key_hash` |
| `0x14` | Block piece, 4,046 bytes | block hash + 4-byte index |

A stored block has an empty public key wherever the key is in the `0x13` records, and gets it back when it is read. Its bytes are the `0x14` pieces in order, then the `0x07` record. A piece fills one database page; redb rounds a larger value up to 2, 4, 8 or more pages. Blocks written before storage format 4 are whole in `0x07`, with their keys.

GhostDAG state (blue scores, blue set, ordering, checkpoint) uses its own prefixes `0x10` to `0x12` in `consensus::storage`.

A block's balances, nonces, contract code, contract storage, receipts and undo record are written together with the block in one sled batch, after the whole block has executed. A block that fails writes nothing.

---

## Network Architecture

### P2P Protocol

- **Transport**: QUIC (`quinn` 0.11, rustls 0.23 on the `aws-lc-rs` provider) with TLS 1.3 only. The only key-exchange group is ML-KEM-1024 and the only cipher suite TLS_AES_256_GCM_SHA384; a peer offering anything else fails the handshake, with no plaintext fallback. Certificates are self-signed and only their structure and validity period are checked; identity is proven on the auth stream instead
- **Authentication**: each node has a persistent ML-DSA-87 key in `{data_dir}/node_pq_key`, and its node ID is the Keccak-256 of the public key. The first stream of every connection (type 0x04) is the auth stream: each side signs Keccak-256(label || role || TLS exporter secret), dialer first, and a peer that fails is closed. ALPN is `irondag/6`
- **Encryption**: all P2P traffic, gossip and sync streams alike, is encrypted by the TLS 1.3 session, which stays confidential as long as ML-KEM-1024 holds. Because the exporter secret comes from that key exchange, the auth stream binding also holds against a quantum attacker. Gossip and sync messages carry no signatures of their own (D5-5). Planned: peer pinning (D5-4)
- **Discovery**: bootstrap peers plus `RequestPeers` / `Peers` exchange; optional STUN lookup of the public IP. Private and loopback addresses are exchanged only between peers that are themselves on private addresses, so a node behind NAT does not spread an address that public peers cannot reach
- **Gossip**: full blocks, compact blocks (6-byte short IDs), and transactions
- **Sync**: block-range and by-hash requests, plus missing-parent requests for DAG gaps

### Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 8546 | HTTP (HTTPS with `--tls-cert` and `--tls-key`) | JSON-RPC API and Prometheus `/metrics`. Binds 127.0.0.1 unless `--rpc-bind` is set; the node does not start if the port is busy |
| 9546 | gRPC | gRPC v1 (`--rpc-port` + 1000), bound to 127.0.0.1 |
| 9547 | gRPC | gRPC v2 (`--rpc-port` + 1001), bound to 127.0.0.1, off unless `--enable-grpc-v2` |
| 8080 | UDP (QUIC) | P2P network |

---

## Security Layers

```
┌─────────────────────────────────────────┐
│           Rate Limiting                 │
│  - Per-IP token bucket (1000/min,       │
│    burst 50 by default)                 │
│  - Auto-ban after repeated violations   │
├─────────────────────────────────────────┤
│           Access Control                │
│  - API-key auth on by default           │
│  - IP whitelist/blacklist               │
│  - CORS origin list                     │
├─────────────────────────────────────────┤
│         Risk Analysis (RPC only)        │
│  - Pattern matching                     │
│  - Risk scoring                         │
│  - Anomaly detection                    │
├─────────────────────────────────────────┤
│        Transaction Validation           │
│  - Post-quantum signature verification  │
│  - Chain ID, balance and nonce checks   │
└─────────────────────────────────────────┘
```

---

## Next Steps

- [Module Reference](Module-Reference) - Detailed module documentation
- [Dependencies](Dependencies) - External libraries used
- [API Reference](API-Reference) - JSON-RPC API guide
