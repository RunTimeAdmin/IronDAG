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
│   ├── mining.rs            # BraidCore Mining (Stream A + B)
│   ├── pow.rs               # Blake3 and Argon2d proof of work
│   ├── mining/              # Mining fairness and transaction ordering
│   ├── network/             # P2P networking
│   ├── rpc.rs               # JSON-RPC server
│   ├── rpc/                 # gRPC servers and rate limiting
│   ├── security/            # Rule-based security & fraud detection
│   ├── pqc/                 # Post-quantum cryptography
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

### Smart Contracts
- **EVM**: Deploy Solidity contracts via SputnikVM (evm 0.41, Shanghai opcodes, precompiles 0x01 to 0x09)
- **MetaMask Read-Only**: Standard JSON-RPC reads work, but transactions need a post-quantum signature, so MetaMask cannot send

### Advanced Features
- **Post-Quantum Cryptography**: ML-DSA-87 (FIPS 204, CNSA 2.0) signatures by default and for block headers, ML-DSA-65 still accepted, SLH-DSA-SHA2-192s (FIPS 205) hash-based signatures, ML-KEM-1024 (FIPS 203) as the P2P TLS key exchange with AES-256-GCM, and ML-DSA-87 peer authentication. ECDSA and Ed25519 transaction signatures are rejected.
- **Rule-Based Security** (experimental): fraud detection, risk scoring, forensic analysis. The node doesn't feed them chain data yet

---

## Status

**Current Phase**: Development. The public testnet runs era 4 (chain ID 11569): watch it on the [block explorer](https://explorer.irondag.io), and see the [testnet policy](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/testnet/POLICY.md). Mainnet has not launched.

Security status and open design items are tracked in the [post-quantum threat model](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/POST_QUANTUM_THREAT_MODEL.md) and [SECURITY.md](https://github.com/RunTimeAdmin/IronDAG/blob/main/SECURITY.md).

---

## License

Business Source License 1.1 (converts to Apache License 2.0 on April 1, 2030). See [LICENSE](https://github.com/RunTimeAdmin/IronDAG/blob/main/LICENSE).
