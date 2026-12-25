# IronDAG: Layer 1 Blockchain

**IronDAG Protocol** | Ticker: **IDAG**

## Executive Summary

> **Status note (December 2026).** Parts of this whitepaper describe plans, not the code on the public testnet. Where it differs from the [README](README.md) status table, the README is current. Not true today:
> - **GhostDAG:** the k-cluster rule (k = 16) and no reward for red blocks are live on the public testnet since the Fork 3 genesis restart on 9 December 2026. Era 4 raises k to 24, measured on the 24-hour 3-node run of 10 to 11 December 2026.
> - **EVM:** SputnikVM with Shanghai opcodes and the precompiles 0x01 to 0x09 (no 0x0a KZG, which is Cancun), but BLOCKHASH reads the selected-parent chain and PREVRANDAO is derived from the selected parent's hash, so both differ from Ethereum. It is not fully EVM-compatible. Transactions need a post-quantum signature, so MetaMask and other ECDSA wallets cannot send.
> - **Signatures:** transactions are signed with ML-DSA-87 (the wallet default from era 4), ML-DSA-65, SLH-DSA-SHA2-192s or, from Fork 3, the opt-in SQIsign level III (isogeny based, smaller, not a NIST standard). Block headers and peer authentication use ML-DSA-87 only (era 4; ML-DSA-65 before). There is no Ed25519 or ECDSA fallback and no dual-signature transaction.
> - **Mining:** Stream B is memory-hard (Argon2d, 64 MiB per hash) but GPU-mineable and not ASIC-proof. Stream A (Blake3) has no ASIC resistance.
> - **Sharding, Verkle trees, privacy and gas sponsorship:** removed in era 4 (roadmap 3.7); none ever ran on the testnet. Section 13 gives the throughput ceiling worked out from the block limits and the load tests measured so far.

IronDAG is a Layer 1 blockchain that combines quantum resistance with post-quantum cryptography and BraidCore mining architecture. Currently ready for testnet deployment, IronDAG integrates advanced features at the protocol level rather than as afterthoughts.

**Websites**: [IRONDAG.network](https://irondag.network) | [IRONDAG.io](https://irondag.io) | [IRONDAG.xyz](https://irondag.xyz)

**Key Differentiators:**
- BraidCore Mining Architecture: IronDAG's multi-stream mining architecture where two parallel mining streams (A and B) cross-reference each other at the parent level, braiding into a single DAG ordered by GHOSTDAG (k-cluster colouring, live since Fork 3)
- Post-Quantum Cryptography — NIST FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87, ML-DSA-65), FIPS 205 (SLH-DSA)
- Rule-Based Fraud Detection & Forensics
- MEV-Aware Transaction Ordering
- EVM via SputnikVM (Shanghai opcodes; precompiles 0x01 to 0x09)

---

## 1. BraidCore Mining Architecture

### Unique Two-Stream BraidCore Design

**Stream A: ASIC Mining**
- Algorithm: Blake3
- Block Time: 10 seconds
- Transactions: 10,000 per block
- Reward: 50 IDAG tokens
- Purpose: Security & decentralization

**Stream B: CPU Mining**
- Algorithm: Argon2d (RFC 9106; 64 MiB, one pass, one lane)
- Block Time: 5 seconds
- Transactions: 5,000 per block
- Reward: 25 IDAG tokens
- Purpose: Accessibility & participation
- **Note**: CPU-only. GPU mining is not implemented: `--mining-backend gpu` is accepted but mines on the CPU, and there is no OpenCL support

**Stream C: removed**
- Stream C had no proof of work. The node does not mine it and Stream C blocks are refused on every path.

### Why BraidCore?

1. **Inclusivity**: Multiple mining algorithms allow various hardware participation
2. **Speed**: Two parallel streams (10 s and 5 s targets) keep blocks arriving frequently
3. **Security**: both streams are proof of work; neither is ASIC-resistant today (D7)
4. **Decentralization**: Two parallel streams prevent single-point centralization

**Implementation**: `src/mining.rs` - Full BraidCore production code

---

## 2. Post-Quantum Cryptography

### NIST FIPS 203 / 204 / 205 — Aligned from Day One

IronDAG implements all three finalized NIST post-quantum cryptography standards natively at the protocol layer, not as an add-on:

**Key Encapsulation:**
- **ML-KEM-1024 (FIPS 203)**: The P2P TLS 1.3 key exchange, implemented by `aws-lc-rs`, with AES-256-GCM traffic encryption (the CNSA 2.0 profile, era 4). It protects all P2P traffic, gossip and sync streams alike, and there is no separate ML-KEM layer. Replaces the X25519MLKEM768 hybrid used before era 4.

**Signature Schemes:**
- **ML-DSA-87 (FIPS 204)** — Lattice-based digital signatures, NIST category 5, the CNSA 2.0 signature. Mandatory for block signing and node identity, and the wallet default from era 4.
- **ML-DSA-65 (FIPS 204)** — The same scheme at category 3. Still accepted for transactions; the default before era 4. Consensus accepts no classical (ECDSA or Ed25519) transaction signatures.
- **SLH-DSA-SHA2-192s (FIPS 205)** — Stateless hash-based signatures. Alternative account type for holders who want security resting only on hash functions, independent of lattice hardness.
- **Ed25519**: the account type still exists in the library, but consensus refuses Ed25519 transaction signatures.

**Account Types:**

```rust
PqAccount::new_ml_dsa_87()    // ML-DSA-87 (FIPS 204), recommended default
PqAccount::new_dilithium3()   // ML-DSA-65 (FIPS 204)
PqAccount::new_sphincsplus()  // SLH-DSA-SHA2-192s (FIPS 205), hash-only trust
PqAccount::new_ed25519()      // Ed25519: library only, refused by consensus
```

**Features:**
- Account type auto-detection

**Implementation**: `src/pqc/accounts.rs`, `src/quic_transport.rs`

### Crypto-Agility

IronDAG is designed so cryptographic algorithms can be upgraded across the network without breaking the chain:

**`hash_version` byte in every BlockHeader:**
The hash algorithm identifier is committed into the PoW hash input itself — not just metadata — so a future node can unambiguously identify which algorithm produced a given block. Current value: `0x01 = BLAKE3`. Peers refuse any other value, so moving to a new PoW hash is a planned fork shipped in a release.

**Capabilities bitmask in P2P handshake:**
Every node advertises its supported algorithms when connecting:

| Bit | Constant | Meaning |
|-----|----------|---------|
| 0 | `CAP_BLAKE3_POW` | BLAKE3 proof-of-work |
| 1 | `CAP_B3MEMHASH` | Retired (B3MemHash); never reused |
| 2 | `CAP_ML_KEM_768` | Retired (a separate ML-KEM-768 layer, replaced by ML-KEM-1024 in TLS) |
| 3 | `CAP_ML_DSA_65` | FIPS 204 signatures |
| 4 | `CAP_SLH_DSA` | FIPS 205 signatures |
| 5 | `CAP_COMPACT_BLOCKS` | Compact block relay |
| 6 | `CAP_SHARDING` | Retired (sharding, removed in era 4) |
| 7 | `CAP_ARGON2D_POW` | Argon2d Stream B mining (required) |
| 8 | `CAP_NETWORK_ERA_3` | Retired (era 3, chain ID 11568); no longer sent |
| 9 | `CAP_NETWORK_ERA_4` | Era 4 rules, chain ID 11569 (required) |

This lets the network negotiate a safe upgrade window before requiring a new capability and rejecting peers that don't support it.

---

## 3. Verkle Trees & Stateless Validation

Removed in era 4 (roadmap 3.7), with the light client. No node build turned Verkle state on, and its proofs were placeholders that checked nothing.

---

## 4. MEV Protection & Transaction Fairness

### MEV Detection & Fairness Analysis

IronDAG includes protocol-level MEV detection and mitigation:

**Detection Capabilities:**
- Sandwich attack identification
- Front-running detection
- Back-running analysis
- Fee concentration monitoring
- Reordering distance calculation

**Fairness Metrics:**
```json
{
  "fairness_score": 0.95,
  "sandwich_detections": 0,
  "frontrun_detections": 0,
  "estimated_mev_value": "0x0",
  "reordering_distance": 0.02
}
```

### Five Ordering Policies

Users and validators choose transaction ordering:

1. **FIFO** - First In, First Out (most fair)
2. **Random** - Prevents front-running completely
3. **Fee-Based** - Maximizes miner revenue
4. **Hybrid** - FIFO with fee boost for old transactions
5. **Time-Weighted** - Age-based priority with fee tiebreaker

**Change Policy via API:**
```bash
IronDAG_setOrderingPolicy --policy "random"
```

**Implementation**: `src/mining/fairness.rs`, `src/mining/ordering.rs`

---

## 5. Rule-Based Fraud Detection & Forensics

> **Experimental.** The node builds these services but feeds them no chain data yet. The risk scorer and the forensic index start empty and stay empty, so scores come back at their defaults and traces find nothing. Their RPC replies carry `"experimental": true`.

### Native Fraud Detection

IronDAG has rule-based security monitoring built into the node:

**Risk Scoring:**
- Real-time transaction risk assessment
- Pattern-based fraud detection
- Confidence scoring
- Address behavior analysis

**Risk Categories:**
- Honeypot contracts
- Mixer services
- Phishing addresses
- High-frequency trading bots
- Suspicious fund movements

### Forensic Analysis Tools

**Fund Tracing:**
```bash
IronDAG_traceFunds --address 0x123... --max-hops 5
```
- Follow money flows across addresses
- Multi-hop transaction tracking
- Value concentration analysis

**Anomaly Detection:**
- Rapid fund movement
- Circular transactions
- Many-to-one patterns (mixers)
- One-to-many patterns (distribution)
- High-frequency small transactions

**Address Summary:**
- Total received/sent
- Unique contacts
- Suspicious patterns
- Risk indicators
- Transaction history

**Implementation**: `src/security/forensics.rs`, `src/security/risk_scoring.rs`

---

## 6. Security Policies & Governance

### Opt-In Behavior Gating

> **Experimental.** Policies are kept in the node's memory and lost on restart. The node checks a transaction against them only when `irondag_evaluateTransactionPolicy` asks, and never refuses a transaction because of one. Replies carry `"experimental": true`.

Users can store security policies and check transactions against them:

**Policy Types:**
- Max risk score thresholds
- Required risk summaries for contracts
- Blocked addresses/labels
- Minimum confidence requirements
- Custom policy rules

**Example Policy:**
```rust
SecurityPolicy {
    name: "No High-Risk Interactions",
    policy_type: MaxRiskScore { threshold: 0.7 },
    action: Reject { reason: "Risk too high" },
    enabled: true
}
```

**Use Cases:**
- DeFi protocols blocking risky addresses
- Wallets warning users about scams
- Exchanges enforcing compliance
- DAOs governing fund movements

**Implementation**: `src/security/policies.rs`

---

## 7. Sharding Architecture

Removed in era 4 (roadmap 3.7). It never ran on the testnet, and its P2P messages and the `CAP_SHARDING` bit are retired.

---

## 8. EVM Compatibility

### Ethereum Smart Contract Support

IronDAG runs an EVM (SputnikVM, Shanghai opcodes). It is not fully EVM-compatible yet: precompiles 0x01 to 0x09 are registered but 0x0a (KZG, Cancun) is not, block-context opcodes differ from Ethereum, and transactions need a post-quantum signature. The list below is the target:

**Target:**
- Solidity smart contracts
- Web3.js/ethers.js integration
- MetaMask wallet support
- Existing Ethereum tooling
- Remix IDE compatibility

**Today:** contracts run on SputnikVM, and the `eth_*` read methods in Appendix B answer standard calls. Sending needs a post-quantum signature, so MetaMask, Remix through an injected wallet and other ECDSA tooling cannot send. There is no `eth_getLogs`, no filter method and no `web3_*` method yet.

**JSON-RPC Methods:**
```javascript
// Ethereum-compatible
eth_blockNumber()
eth_getBalance(address)
eth_sendTransaction(tx)
eth_call(tx)
eth_estimateGas(tx)

// IronDAG-specific extensions
irondag_getFairnessMetrics()
irondag_getRiskScore(address)
irondag_traceFunds(address)
```

**Implementation**: `src/evm/`, `src/rpc.rs`

---

## 9. GhostDAG Consensus

### BlockDAG Architecture

IronDAG orders its BlockDAG with GHOSTDAG's k-cluster rule (Fork 3; k = 24 from era 4, 16 in era 3). A red block keeps its transactions but earns no reward and adds no work:

**Features:**
- Parallel block production
- Blue/Red block classification
- Topological ordering
- Fork choice by blue work (the work of a block's blue past)
- Block time targets of 5 s (Stream B) and 10 s (Stream A)

**Compared with a single chain:**
- Parallel blocks are merged instead of orphaned. A blue block adds its work and earns its reward; a red block's transactions still apply, but it earns nothing and adds no work.
- Two streams with different proof of work feed one ordering.

**Live numbers:** `irondag_getDagStats` returns the node's current blue and red block counts. No throughput figure has been measured on the testnet.

**Implementation**: `src/consensus/` (`kcluster.rs` for the colouring, `order.rs` for the ordering)

---

## 10. Production Monitoring

### Prometheus & Grafana Integration

Complete observability out of the box:

**Metrics Collected:**
- Blocks mined per stream
- Transaction throughput (TPS)
- Mining rewards
- Network peers
- Transaction pool size
- Block size distribution

**Pre-built Dashboards:**
1. IronDAG Blockchain Overview
2. Mining Metrics (per-stream)
3. Network Metrics
4. Transaction Metrics

**Access:**
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3001` (user `admin`, password from `GRAFANA_ADMIN_PASSWORD`)

**Implementation**: `src/metrics.rs`, `grafana/`

---

## 11. Developer Experience

### Complete API Suite

**JSON-RPC API:**
- 69 JSON-RPC methods: 48 IronDAG-specific (`irondag_*`), 19 `eth_*` and 2 `net_*`
- An Ethereum-compatible subset (no `eth_getLogs`, filters or `web3_*` yet)
- Security, forensics, PQ accounts, DAG stats
- HTTP only (no WebSocket or `eth_subscribe` yet)
- Rate limiting built-in

**Block Explorer:**
- Real-time blockchain data
- Transaction search
- Address lookup
- Fairness metrics
- Security analysis
- Forensic tools

**SDKs (Planned):**
- JavaScript/TypeScript
- Python
- Rust
- Go

---

## 12. Architecture Overview

### System Components

```
┌─────────────────────────────────────────────┐
│          IronDAG Node Architecture            │
├─────────────────────────────────────────────┤
│                                             │
│  ┌─────────────────────────────────────┐   │
│  │   BraidCore Mining Manager          │   │
│  │  ┌─────┐ ┌─────┐                  │   │
│  │  │  A  │ │  B  │                  │   │
│  │  │ 10s │ │  5s │                  │   │
│  │  └─────┘ └─────┘                  │   │
│  └─────────────────────────────────────┘   │
│             ↓                               │
│  ┌─────────────────────────────────────┐   │
│  │    GhostDAG Consensus Engine        │   │
│  │  • Block ordering                   │   │
│  │  • Blue/Red classification          │   │
│  └─────────────────────────────────────┘   │
│             ↓                               │
│  ┌─────────────────────────────────────┐   │
│  │       Blockchain State              │   │
│  │  • Account balances                 │   │
│  │  • Smart contracts (EVM)            │   │
│  └─────────────────────────────────────┘   │
│             ↓                               │
│  ┌─────────────────────────────────────┐   │
│  │    Security & Fairness Layer        │   │
│  │  • MEV Detection                    │   │
│  │  • Risk Scoring                     │   │
│  │  • Forensic Analysis                │   │
│  │  • Policy Enforcement               │   │
│  └─────────────────────────────────────┘   │
│             ↓                               │
│  ┌─────────────────────────────────────┐   │
│  │      Storage & Persistence          │   │
│  │  • Sled Database                    │   │
│  │  • State persistence                │   │
│  │  • Transaction indexing             │   │
│  └─────────────────────────────────────┘   │
│             ↓                               │
│  ┌──────────────┬──────────────────────┐   │
│  │  JSON-RPC    │   P2P Network        │   │
│  │  API Server  │   • Peer discovery   │   │
│  │  Port 8545   │   • Block prop       │   │
│  └──────────────┴──────────────────────┘   │
└─────────────────────────────────────────────┘
```

---

## 13. Performance Characteristics

### Throughput

The block limits give a ceiling:

- A block holds at most 30,000,000 gas (`MAX_BLOCK_GAS`) and 4 MiB (`MAX_BLOCK_SIZE`).
- An ML-DSA-65 transfer costs 21,000 gas and takes about 5 KB, so size binds first: about 800 transfers per block.
- The streams target one block every 10 s (Stream A) and every 5 s (Stream B), 0.3 blocks a second together.
- That puts the ceiling near 240 ML-DSA-65 transfers a second. An ML-DSA-87 transfer takes about 7.4 KB and 27,000 gas, so about 560 fit a block, near 170 a second (estimated from key and signature sizes). SLH-DSA (about 16 KB a signature) and SQIsign (790,000 extra gas a check) transactions lower it.

Measured on the testnet (two nodes run by the maintainer, ML-DSA-87 transfers, 13 December 2026): a peak of 105 transfers a second over 30 s, and 28 a second on average over a five-minute run, with every accepted transfer mined. Those runs were limited by the load tool's sender count and the time to mining, not by full blocks. Results and method are in [docs/testnet/LOAD_TEST.md](docs/testnet/LOAD_TEST.md).

### Latency

- **Inclusion:** the next block on either stream; at the targets one comes every 3.3 s on average.
- **Finality:** a block becomes final for a node once it is 200 places below the newest in that node's applied order (`MAX_REORG_UNDO`); the RPC `finalized` tag returns it. A deeper reorg is refused, so the node never undoes it, but this is final for that node only.

### Storage

- **Block size:** at most 4 MiB.
- **Transaction size:** about 7.4 KB for ML-DSA-87, 5 KB for ML-DSA-65, 435 bytes for SQIsign level III.

---

## 14. Security Model

### Threat Resistance

**Quantum Attacks:** Transaction signatures are post-quantum (ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s, or the opt-in SQIsign level III from Fork 3), and block signatures are ML-DSA-87. P2P peers are authenticated with ML-DSA-87 node keys, and the TLS key exchange is ML-KEM-1024 with AES-256-GCM, so recorded traffic stays confidential as long as ML-KEM-1024 holds (era 4; there is no classical second layer). Gossip and sync messages no longer carry Ed25519 signatures (D5-5); the authenticated channel covers them. Other open items: the consensus fixes listed in docs/POST_QUANTUM_THREAT_MODEL.md.
**51% Attacks:** ✅ Mitigated (BraidCore)
**MEV Exploitation:** ✅ Detected & mitigated
**Front-Running:** ✅ Preventable (ordering policies)
**Sybil Attacks:** ✅ PoW protection
**Eclipse Attacks:** ✅ Peer diversity
**DoS Attacks:** ✅ Rate limiting, pool limits

### Cryptographic Primitives

- **Hashing**: Blake3, SHA-256, Keccak-256
- **Signatures**: ML-DSA-87 and ML-DSA-65 (FIPS 204), SLH-DSA-SHA2-192s (FIPS 205). Ed25519 and ECDSA are not accepted by consensus.
- **Key Exchange**: ML-KEM-1024 (FIPS 203) in QUIC/TLS 1.3, the only group P2P accepts, with AES-256-GCM the only cipher suite

---

## 15. Supply

The supply cap is 2,500,000,000 IDAG, genesis allocations included. The node enforces it from Fork 7 on, which has no start height yet ([SPEC.md](SPEC.md), RWD-5).

---

## 16. Comparison with Other L1s

| Feature | IronDAG | Ethereum | Solana | Cardano | Kaspa |
|---------|-------|----------|--------|---------|-------|
| **Post-Quantum** | ✅ Native | ❌ | ❌ | ❌ | ❌ |
| **MEV Protection** | ✅ Built-in | 🟡 External | ❌ | ❌ | ✅ |
| **Rule-Based Security** | ✅ Native | ❌ | ❌ | ❌ | ❌ |
| **DAG Consensus** | ✅ GHOSTDAG k-cluster (k = 24 from era 4, Fork 3) | ❌ | ❌ | ❌ | ✅ |
| **EVM Compatible** | 🟡 Precompiles 0x01-0x09; block context differs | ✅ | ❌ | ❌ | ❌ |
| **TPS** | Not measured; ceiling about 240 (section 13) | 15-30 | 65,000 | 250 | 32,000+ |
| **Block Time** | 5-10s | 12s | 0.4s | 20s | 1s |

---

## 17. Use Cases

### DeFi Applications
- Decentralized exchanges (DEXs)
- Lending/borrowing protocols
- Stablecoins
- Yield farming
- Options/derivatives

### Enterprise Solutions
- Supply chain tracking
- Identity management
- Healthcare records
- Financial settlements
- Compliance systems

### NFT & Gaming
- NFT marketplaces
- GameFi platforms
- Digital collectibles
- Metaverse assets
- Play-to-earn games

### AI & Machine Learning
- On-chain AI inference
- Model marketplaces
- Data provenance
- Federated learning
- AI agent coordination

> **Note:** AI/ML capabilities described above are under consideration for implementation as a separate L2 service or RPC-layer enhancement. They are not part of the L1 consensus protocol. Current L1 validation uses deterministic rule-based logic only.

---

## 18. Roadmap

### Phase 1: Core Implementation ✅
- Core blockchain ✅
- BraidCore mining ✅
- GHOSTDAG k-cluster colouring ✅ (Fork 3; k = 24 from era 4)
- P2P networking ✅
- Storage persistence ✅
- JSON-RPC API (69 methods) ✅

### Phase 2: Advanced Features ✅
- Post-quantum crypto ✅
- MEV protection ✅
- Security forensics (experimental, not fed chain data yet)
- Block explorer ✅
- Monitoring (Prometheus/Grafana) ✅

### Phase 3: Testnet Launch (Current)
- ✅ Testnet-ready deployment
- ⚠️ Multi-node testing (recommended)
- ⚠️ Documentation polish
- ⚠️ Testnet configuration guide

### Phase 4: Ecosystem (Q2 2026)
- Public testnet launch
- Developer SDKs
- Wallet integrations
- Bridge to Ethereum
- Community building

### Future Phase: AI Integration (Timeline TBD)
- zkML verification
- On-chain AI inference
- Model registry
- Verifiable computation
- AI agent framework

**Note:** Planned as L2/RPC layer service, not part of L1 mainnet launch.

### Phase 5: Governance (Q3 2026)
- On-chain governance
- Parameter adjustment
- Upgrade mechanisms
- Community voting
- Treasury management

---

## 19. Technical Specifications

### Node Requirements

**Minimum:**
- CPU: 4 cores
- RAM: 8 GB
- Storage: 100 GB SSD
- Network: 10 Mbps

**Recommended:**
- CPU: 8+ cores
- RAM: 16+ GB
- Storage: 500 GB NVMe SSD
- Network: 100+ Mbps

### Software Stack

- **Language**: Rust 1.75+
- **Database**: Sled (embedded)
- **Networking**: Tokio async runtime
- **Cryptography**: RustCrypto (including `ml-dsa`, `slh-dsa`), `aws-lc-rs` for the P2P TLS provider
- **EVM**: SputnikVM (evm 0.41)
- **Monitoring**: Prometheus

---

## 20. Getting Started

### Installation

```powershell
# Clone repository
git clone https://github.com/RunTimeAdmin/IronDAG
cd IronDAG/irondag-blockchain

# Build node
cargo build --release

# Run node
./target/release/irondagd --config irondag.toml
```

### Configuration

```toml
# irondag.toml: top-level keys, no [sections]
port = 30480
rpc_port = 8545
miner_address = "0x0101010101010101010101010101010101010101"
```

### Running Services

```powershell
# Start Prometheus & Grafana
cd grafana
docker-compose up -d

# Access dashboards
# Grafana: http://localhost:3001
# Prometheus: http://localhost:9090
```

---

## 21. API Examples

### Get Fairness Metrics

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "IronDAG_getMevMetrics",
    "params": [10],
    "id": 1
  }'
```

### Check Risk Score

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "IronDAG_getRiskScore",
    "params": ["0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb"],
    "id": 1
  }'
```

### Trace Funds

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "IronDAG_traceFunds",
    "params": ["0x123...", 5, 10],
    "id": 1
  }'
```

---

## 22. Security Audits

### Planned Audits
- [ ] Trail of Bits (Q1 2026)
- [ ] OpenZeppelin (Q2 2026)
- [ ] CertiK (Q2 2026)
- [ ] Quantstamp (Q3 2026)

### Bug Bounty Program
- Launch: Q2 2026
- Rewards: Up to $100,000
- Scope: Core protocol, smart contracts

---

## 23. Community & Support

### Resources
- **Website**: https://IronDAG.io
- **GitHub**: https://github.com/RunTimeAdmin/IronDAG
- **Documentation**: https://docs.IronDAG.io 
- **Discord**: https://discord.gg/IronDAG (Coming soon)

### Developer Support
- Stack Overflow: `IronDAG` tag
- GitHub Issues
- Discord #dev-support channel
- Monthly community calls

---

## 24. Team

### Core Contributors
- Core development team
- Additional team members to be announced

### Advisors
- To be announced

---

## 25. Legal & Compliance

### Regulatory Compliance
- GDPR compliant
- AML/KYC at exchange level only
- Open-source and transparent

---

## Conclusion

IronDAG is a Layer 1 blockchain that integrates:

✅ **Quantum Resistance** - Future-proof cryptography
✅ **Rule-Based Security** - Fraud detection, forensics and policies (experimental)  
✅ **BraidCore Mining** - Multi-stream architecture
✅ **Fair Transaction Ordering** - MEV protection
🟡 **EVM** - SputnikVM, Shanghai opcodes, precompiles 0x01 to 0x09; block context not yet Ethereum-equal

**IronDAG delivers post-quantum security with BraidCore mining architecture.**

---

## Appendix A: File Structure

Main folders of `irondag-blockchain/src` (not every file):

```
IronDAG/
├── irondag-blockchain/
│   ├── src/
│   │   ├── bin/node.rs              # Node binary (irondagd)
│   │   ├── blockchain/              # Blocks, validation, state, execution
│   │   ├── consensus/               # GHOSTDAG: k-cluster colouring, ordering
│   │   ├── mining.rs, mining/       # BraidCore mining, fairness, tx ordering
│   │   ├── pow.rs                   # Proof of work (Blake3, Argon2d)
│   │   ├── evm/                     # SputnikVM integration, precompiles
│   │   ├── pqc/                     # Post-quantum accounts and signatures
│   │   ├── network.rs, network/     # P2P, sync, orphan pool
│   │   ├── quic_transport.rs        # QUIC with ML-KEM-1024 TLS
│   │   ├── rpc.rs, rpc/             # JSON-RPC API
│   │   ├── storage.rs               # Sled persistence
│   │   ├── security/                # Risk scoring, forensics, policies
│   │   └── metrics.rs               # Prometheus metrics
│   ├── fuzz/                        # cargo-fuzz targets
│   └── Cargo.toml
├── irondag-desktop/                 # Desktop wallet
├── grafana/                         # Monitoring dashboards
└── docs/                            # Documentation
```

---

## Appendix B: RPC Methods (Selected)

### Ethereum-Compatible Methods
- `eth_blockNumber`
- `eth_getBalance`
- `eth_getTransactionCount`
- `eth_getBlockByNumber`
- `eth_getBlockByHash`
- `eth_getTransactionByHash`
- `eth_getTransactionReceipt`
- `eth_sendTransaction`
- `eth_sendRawTransaction`
- `eth_call`
- `eth_estimateGas`
- `eth_gasPrice`
- `eth_chainId`
- `eth_syncing`
- `eth_getCode`
- `eth_getStorageAt`
- `eth_feeHistory`
- `eth_maxPriorityFeePerGas`
- `eth_getBlockTransactionCountByNumber`
- `net_version`
- `net_peerCount`

All 19 `eth_*` and both `net_*` methods are listed above.

### IronDAG-Specific Methods

**DAG & Consensus:**
- `irondag_getDagStats`, `irondag_getTps`, `irondag_getBlueScore`

**Fairness & MEV:**
- `irondag_getMevMetrics`, `irondag_getBlockFairness`
- `irondag_setOrderingPolicy`, `irondag_getOrderingPolicy`
- `irondag_getFairnessMetrics`

**Security & Risk** (experimental):
- `irondag_getRiskScore`, `irondag_getRiskLabels`
- `irondag_getTransactionRisk`
- `irondag_detectAnomalies`

**Forensics** (experimental):
- `irondag_traceFunds`, `irondag_getAddressSummary`
- `irondag_findRelatedAddresses`

**Post-Quantum:**
- `irondag_getPqAccountType`

**Policies** (experimental):
- `irondag_addSecurityPolicy`, `irondag_removeSecurityPolicy`
- `irondag_getSecurityPolicies`

*69 methods in all, 48 of them `irondag_*`. See `wiki/API-Reference.md` for the rest.*

---

**Document Version**: 1.1
**Last Updated**: December 2026
**Status**: Public testnet (era 4)

---

*IronDAG: Building the Future of Decentralized Finance*

