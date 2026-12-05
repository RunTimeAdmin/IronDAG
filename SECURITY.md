# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| 0.3.x-testnet | Testnet (Current) |
| < 1.0   | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them via one of the following methods:

### Email Security Team
- **Email**: security@irondag.io
- **Subject**: "Security Vulnerability Report"
- **Response Time**: We aim to respond within 48 hours

### Security Advisory Format
Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)
- Your contact information

### What to Expect
- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 7 days
- **Fix Timeline**: Depends on severity
- **Disclosure**: After fix is deployed (coordinated disclosure)

### Severity Levels
- **Critical**: Remote code execution, fund loss, network compromise
- **High**: Significant impact on security or functionality
- **Medium**: Moderate impact with workarounds
- **Low**: Minor issues with minimal impact

### Responsible Disclosure
We follow responsible disclosure practices:
- We will credit you for reporting (if desired)
- We will work with you to understand and resolve the issue
- We will coordinate public disclosure after a fix is available

### Bug Bounty Program
**Status**: Coming at mainnet launch

We plan to launch a bug bounty program after mainnet launch. Rewards will be based on severity and impact.

---

## Cryptographic Design

### NIST Post-Quantum Standards

IronDAG uses the three finalized NIST post-quantum standards. Consensus accepts only ML-DSA-65 or SLH-DSA transaction signatures; ECDSA and Ed25519 are rejected. See [docs/POST_QUANTUM_THREAT_MODEL.md](docs/POST_QUANTUM_THREAT_MODEL.md) for open items.

| Standard | Algorithm | Use |
|----------|-----------|-----|
| FIPS 203 | ML-KEM-768 | Separate P2P layer for gossip frames; not bound to the authenticated session |
| FIPS 204 | ML-DSA-65 | Mandatory block signatures; default transaction signatures |
| FIPS 205 | SLH-DSA-SHA2-192s | Alternative account type (hash-only trust) |

**ML-KEM-768 (FIPS 203):** Implemented via the `ml-kem` Rust crate: pure Rust, no C bindings, works identically on Windows, Linux, and macOS. Used in a separate P2P layer (stream 0x03) to key AES-256-GCM encryption of gossip frames only, not sync streams. It is not bound to the authenticated session and falls back to plaintext-over-TLS if a handshake fails or is throttled. Peer identity comes from the ML-DSA-65 auth stream (D5-2), and the TLS key exchange is classical X25519, so P2P traffic is not post-quantum encrypted end to end. Not involved in block or transaction data.

**ML-DSA-65 (FIPS 204):** Implemented via RustCrypto `ml-dsa` (pure Rust, strict signature decoding). Secret keys are stored as the 32-byte FIPS 204 seed. The default account type (`PqAccount::new_dilithium3()`). Every non-genesis block must carry a valid ML-DSA-65 signature from the key whose Keccak-256 the header commits to in `miner_key_hash` (covered by the proof-of-work hash). A transaction signature only counts if its public key derives to the sender address.

**SLH-DSA-SHA2-192s (FIPS 205):** Implemented via the pure-Rust `slh-dsa` crate (FIPS 205 final, NIST category 3, pinned release candidate, not yet independently audited). Available as `PqAccount::new_sphincsplus()` for accounts that want security resting only on hash functions, independent of lattice hardness. Signatures use the FIPS 205 context string `IronDAG-tx-v1` and hedged randomness.

### Crypto-Agility

The protocol is designed so cryptographic algorithms can be upgraded across the network without a disruptive hard fork:

- **`hash_version: u8` in `BlockHeader`** — The hash algorithm identifier is included as an input to the PoW hash itself. Current value: `0x01` (BLAKE3). When a governance action schedules a new hash algorithm at a future block height, all nodes switch deterministically and the version byte changes, making the upgrade verifiable from block data alone.

- **`capabilities: u32` bitmask in P2P handshake** — Each node advertises which algorithms it supports (`CAP_ML_KEM_768`, `CAP_ML_DSA_65`, `CAP_SLH_DSA`, `CAP_BLAKE3_POW`, `CAP_B3MEMHASH`, `CAP_COMPACT_BLOCKS`). This enables the network to observe capability adoption before enforcing a new minimum, preventing a hard split.

### Classical Security Layer

- **ECDSA secp256k1** (EIP-155): All Ethereum-compatible transaction signing. Chain ID 11567 enforced for replay protection.
- **AES-256-GCM**: Gossip frame encryption under an HKDF-SHA256 key from the ML-KEM-768 exchange (gossip only, not sync streams).
- **BLAKE3**: Block and Merkle hashing; B3MemHash (memory-hard BLAKE3 variant) for Stream B PoW.

### Scope for Bug Reports

The following are in scope for security reports:
- Any bypass of P2P peer authentication (ML-DSA-65 auth stream)
- Signature forgery in ML-DSA-65 or SLH-DSA paths
- Chain ID replay attacks
- RPC authentication bypass
- PoW verification bypass
- Consensus rule violations leading to chain splits

---

**Thank you for helping keep IronDAG secure!**

---

Copyright (c) 2024-2025 IronDAG Contributors  
Licensed under the BUSL-1.1 License
