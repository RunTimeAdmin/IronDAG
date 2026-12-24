# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x (public testnet, era 4) | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them via one of the following methods:

### Private report on GitHub
- **Report**: [open a private vulnerability report](https://github.com/RunTimeAdmin/IronDAG/security/advisories/new). Only you and the maintainers can see it.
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

IronDAG uses the three finalized NIST post-quantum standards. Consensus accepts ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s and, from Fork 3, the opt-in SQIsign level III for transaction signatures; ECDSA and Ed25519 are rejected. SQIsign (NIST additional signatures, round 3) is not a standard and has not been audited; block headers and peer authentication use ML-DSA-87. See [docs/POST_QUANTUM_THREAT_MODEL.md](docs/POST_QUANTUM_THREAT_MODEL.md) for open items.

| Standard | Algorithm | Use |
|----------|-----------|-----|
| FIPS 203 | ML-KEM-1024 | The P2P TLS 1.3 key exchange, the only group accepted (era 4) |
| FIPS 204 | ML-DSA-87 | Mandatory block signatures and node identities (era 4); default transaction signatures |
| FIPS 204 | ML-DSA-65 | Transaction signatures (the default before era 4) |
| FIPS 205 | SLH-DSA-SHA2-192s | Alternative account type (hash-only trust) |

**ML-KEM-1024 (FIPS 203):** Implemented by `aws-lc-rs` as the P2P TLS 1.3 key exchange (era 4; the X25519MLKEM768 hybrid before). It is the only group P2P accepts, and TLS_AES_256_GCM_SHA384 the only cipher suite: a peer that offers anything else fails the handshake, with no downgrade and no plaintext fallback. All P2P traffic, gossip and sync streams alike, is encrypted by that session, and it stays confidential as long as ML-KEM-1024 holds (there is no classical second layer). Peer identity comes from the ML-DSA-87 auth stream (D5-2), bound to the TLS session. TLS certificates are self-signed ECDSA P-256 and carry no trust. Gossip and sync messages carry no signature of their own. Not involved in block or transaction data.

**ML-DSA-87 and ML-DSA-65 (FIPS 204):** Implemented via RustCrypto `ml-dsa` (pure Rust, strict signature decoding). Secret keys are stored as the 32-byte FIPS 204 seed. ML-DSA-87 (`PqAccount::new_ml_dsa_87()`, NIST category 5, the CNSA 2.0 signature) is the wallet default from era 4; ML-DSA-65 (`PqAccount::new_dilithium3()`, category 3) stays accepted for transactions. Every non-genesis block must carry a valid ML-DSA-87 signature from the key whose Keccak-256 the header commits to in `miner_key_hash` (covered by the proof-of-work hash). A transaction signature only counts if its public key derives to the sender address. Every signature uses the context string for its purpose: `IronDAG-tx-v1` (transactions), `IronDAG-block-v1` (block headers), `IronDAG-peer-v1` (P2P auth) and `IronDAG-genesis-v1` (genesis allocations).

**SLH-DSA-SHA2-192s (FIPS 205):** Implemented via the pure-Rust `slh-dsa` crate (FIPS 205 final, NIST category 3, pinned release candidate, not yet independently audited). Available as `PqAccount::new_sphincsplus()` for accounts that want security resting only on hash functions, independent of lattice hardness. Signatures use the same per-purpose context strings as ML-DSA and hedged randomness.

### Crypto-Agility

The protocol is designed so cryptographic algorithms can be upgraded across the network without a disruptive hard fork:

- **`hash_version: u8` in `BlockHeader`**: the hash algorithm identifier is included as an input to the PoW hash itself. Current value: `0x01` (BLAKE3). Fork 5 reserves `0x02` (`RULES_VERSION_FORK5`): the hash algorithms stay the same, and the byte marks the new rules so that a node without them refuses the block at once. Fork 5 starts at block 525,000: every block below it must declare `0x01`, and every block from it on `0x02`, up to Fork 6. Fork 6 starts at block 1,000,000, and every block from there on must declare `0x03` (`RULES_VERSION_FORK6`). Blocks with any other value are refused (`precheck_block`). Changing the algorithm is a hard fork shipped in a new release; there is no on-chain scheduler (the governance scheduler was removed in roadmap item 1.8).

- **`capabilities: u32` bitmask in P2P handshake**: each node advertises what it supports, and refuses a peer without Blake3 proof of work, Argon2d proof of work and the current era (`REQUIRED_CAPABILITIES` in `network.rs`). Retired bits are never reused.

### Classical Security Layer

- **ECDSA secp256k1**: not accepted for transactions; consensus takes only ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s or SQIsign level III signatures. The era's chain ID (11569 in era 4) is enforced for replay protection.
- **Network eras**: each consensus restart starts a new era (`types::NETWORK_ERA`, now 4) with its own chain ID, so a transaction signed in an earlier era does not verify. The genesis block commits to the era and chain ID, so its hash changes and the `--genesis-hash` pin tells eras apart; the data directory is stamped with its era and a node refuses another era's data; and peers must advertise the current era's capability bit, so an older node is refused at the handshake.
- **TLS 1.3 (rustls on `aws-lc-rs`)**: P2P transport encryption with the ML-KEM-1024 key exchange and AES-256-GCM, ALPN `irondag/6`.
- **BLAKE3**: Block and Merkle hashing, and Stream A PoW.
- **Argon2d (RFC 9106)**: Stream B PoW, 64 MiB, one pass, one lane. Memory-hard, GPU-mineable, not ASIC-proof (D7, `docs/STREAM_B_ARGON2D.md`).

### Scope for Bug Reports

The following are in scope for security reports:
- Any bypass of P2P peer authentication (ML-DSA-87 auth stream)
- Signature forgery in ML-DSA, SLH-DSA or SQIsign paths, including SQIsign malleability that gets past the witness commitment
- Chain ID replay attacks
- RPC authentication bypass
- PoW verification bypass
- Consensus rule violations leading to chain splits

---

**Thank you for helping keep IronDAG secure!**

---

Copyright (c) 2024-2025 IronDAG Contributors  
Licensed under the BUSL-1.1 License
