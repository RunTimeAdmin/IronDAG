# IronDAG Blockchain Wiki

**IronDAG Protocol** | Ticker: **IDAG**

Post-quantum Layer 1 BlockDAG with BraidCore dual-stream mining and GHOSTDAG k-cluster ordering (Fork 3, k = 24 from era 4).

---

## Quick Links

| Section | Description |
|---------|-------------|
| [Architecture Overview](Architecture-Overview) | System design and component relationships |
| [Module Reference](Module-Reference) | Complete module documentation |
| [Dependencies](Dependencies) | External crates and libraries |
| [API Reference](API-Reference) | JSON-RPC API documentation |
| [Getting Started](Getting-Started) | Setup and running nodes |

---

## Project Structure

```
irondag-blockchain/
├── src/
│   ├── bin/node.rs          # irondagd node binary
│   ├── blockchain/          # Core blockchain (blocks, transactions)
│   ├── consensus/           # GhostDAG consensus engine
│   ├── evm/                 # Ethereum Virtual Machine integration
│   ├── sharding/            # Horizontal sharding
│   ├── mining.rs            # BraidCore Mining (Stream A + B)
│   ├── pow.rs               # Blake3 and Argon2d proof of work
│   ├── mining/              # Mining fairness and transaction ordering
│   ├── network/             # P2P networking
│   ├── rpc.rs               # JSON-RPC server
│   ├── rpc/                 # gRPC servers and rate limiting
│   ├── security/            # Rule-based security & fraud detection
│   ├── account_abstraction/ # Smart contract wallets (native, not ERC-4337)
│   ├── oracles/             # Built-in oracle network
│   ├── privacy/             # zk-SNARK privacy layer
│   ├── pqc/                 # Post-quantum cryptography
│   ├── verkle/              # Verkle trees for stateless clients
│   ├── governance/          # On-chain governance
│   ├── recurring/           # Recurring transactions
│   ├── stop_loss/           # Stop-loss orders
│   ├── storage.rs           # Persistent storage (sled)
│   └── ...
├── tests/                   # Integration tests
├── examples/                # Example code
└── proto/                   # gRPC protocol definitions
```

---

## Key Features

### Core Blockchain
- **GHOSTDAG ordering**: DAG-based ordering for parallel block production; from Fork 3 the k-cluster rule (k = 24 from era 4) colours late parallel blocks red, and red blocks mint nothing
- **BraidCore Mining**: Two parallel mining streams, Stream A (Blake3, 10s target) and Stream B (Argon2d, 64 MiB, 5s target). Block difficulty is set by consensus, not by the miner.
- **Horizontal Sharding**: Multiple shards and cross-shard transactions (off by default)

### Smart Contracts
- **EVM**: Deploy Solidity contracts via SputnikVM (evm 0.41, Shanghai opcodes, precompiles 0x01 to 0x09)
- **MetaMask Read-Only**: Standard JSON-RPC reads work, but transactions need a post-quantum signature, so MetaMask cannot send

### Advanced Features
- **Account Abstraction**: Smart contract wallets, multi-sig, social recovery
- **Privacy Layer**: zk-SNARKs for private transfers (Groth16 on BN254; experimental, off by default, not quantum resistant)
- **Post-Quantum Cryptography**: ML-DSA-65 (FIPS 204) signatures by default, SLH-DSA-SHA2-192s (FIPS 205) hash-based signatures, ML-KEM-768 (FIPS 203) inside the hybrid X25519MLKEM768 P2P TLS key exchange, and ML-DSA-65 peer authentication. ECDSA and Ed25519 transaction signatures are rejected.
- **Built-in Oracles**: Native price feeds and VRF randomness
- **Rule-Based Security**: Fraud detection, risk scoring, forensic analysis

---

## Status

**Current Phase**: Development. The public testnet is retired and a relaunch is in progress; there is no public RPC endpoint or explorer right now.

Security status and open design items are tracked in the [post-quantum threat model](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/POST_QUANTUM_THREAT_MODEL.md) and [SECURITY.md](https://github.com/RunTimeAdmin/IronDAG/blob/main/SECURITY.md).

---

## License

Business Source License 1.1 (converts to Apache License 2.0 on April 1, 2030). See [LICENSE](https://github.com/RunTimeAdmin/IronDAG/blob/main/LICENSE).
