# IronDAG

<div align="center">

![IronDAG Logo](brand-assets/logos/irondag_project_logo.png)

**Post-Quantum Layer 1 BlockDAG**

[![License: BUSL-1.1](https://img.shields.io/badge/License-BUSL--1.1-lightgrey.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.90+-orange.svg)](https://www.rust-lang.org/)
[![EVM Compatible](https://img.shields.io/badge/EVM-Compatible-blue.svg)](https://ethereum.org/)
[![Chain ID](https://img.shields.io/badge/Chain%20ID-11567-purple.svg)](https://irondag.io)
[![Status](https://img.shields.io/badge/Status-Testnet_retired%2C_relaunch_in_progress-orange.svg)](https://irondag.io)

[Website (paused notice)](https://irondag.io) &nbsp;|&nbsp; [Whitepaper](IronDAG_WHITEPAPER.md) &nbsp;|&nbsp; [Wiki](wiki/Home.md)

</div>

---

## Overview

**IronDAG** is a Layer 1 blockchain that accepts only post-quantum transaction signatures. It combines GhostDAG parallel consensus with BraidCore dual-stream mining and an EVM.

| Field | Value |
|-------|-------|
| **Ticker** | $IDAG |
| **Max Supply** | 10,000,000,000 IDAG (10B, hard cap in code); planned split 70% mining, 30% genesis (vested) |
| **Chain ID** | 11567 |
| **Consensus** | GhostDAG (BlockDAG, parallel block production) |
| **Mining** | BraidCore: Stream A (Blake3, ~10s, 50 IDAG) + Stream B (B3MemHash, ~5s, 25 IDAG) |
| **Smart Contracts** | EVM via SputnikVM (evm 0.41, Shanghai rules) |
| **Security** | Post-quantum signatures only: FIPS 204 ML-DSA-65 (default), FIPS 205 SLH-DSA-SHA2-192s · P2P peers authenticated with ML-DSA-65 node keys (TLS 1.3 key exchange is the hybrid X25519MLKEM768, so P2P traffic is encrypted against recorded-traffic attacks) |
| **Fee Model** | Of the fee a sender pays, the base-fee part is burned and the rest is split 50% burned, 50% to the block's coinbase |

---

## BraidCore Mining

BraidCore is IronDAG's dual-stream parallel mining architecture. Two independent PoW streams cross-reference each other at the parent level, braiding into a single GhostDAG consensus layer:

| Stream | Algorithm | Target Block Time | Reward | Hardware |
|--------|-----------|-------------------|--------|----------|
| **Stream A** | Blake3 | ~10 seconds | 50 IDAG | CPU |
| **Stream B** | B3MemHash (SIMD, 256 KB buffer) | ~5 seconds | 25 IDAG | CPU |

Both streams run by default; `--single-stream` mines Stream A only. Block difficulty is a consensus rule (design item D1): difficulty is the expected number of hashes, set by an LWMA over the stream's recent blocks in the block's ancestry, so miners cannot choose it. B3MemHash is not yet memory-hard (open item D7). Stream C blocks are refused on every path, and the node does not mine Stream C. Block rewards halve every 12,614,400 blocks.

---

## Technical Highlights

- **GhostDAG Consensus**: DAG-based consensus allowing parallel block production with blue-score ordering
- **EVM Compatible**: Deploy and call Solidity contracts. Transactions must be signed with a post-quantum key, so MetaMask and other ECDSA wallets can read state but cannot send transactions.
- **SIMD-Accelerated Mining**: AVX2/SSE2 optimized B3MemHash for Stream B
- **Post-Quantum Signatures**: Consensus accepts only ML-DSA-65 (FIPS 204) or SLH-DSA-SHA2-192s (FIPS 205) transaction signatures; ECDSA and Ed25519 are rejected. Every non-genesis block carries the miner's post-quantum signature (nodes sign with ML-DSA-65). P2P peers are authenticated with their persistent ML-DSA-65 node key (D5-2). The QUIC/TLS 1.3 key exchange is the hybrid X25519MLKEM768 (X25519 plus ML-KEM-768, FIPS 203, via `aws-lc-rs`) with no classical fallback, so gossip and sync traffic is protected against an attacker who records it now and has a quantum computer later (D5-3). Per-message Ed25519 signatures on gossip and sync remain until D5-5. See [the PQ threat model](docs/POST_QUANTUM_THREAT_MODEL.md) for what is and is not covered.
- **Verkle State Proofs (experimental, off by default)**: KZG commitments on BN254. Pairing-based, so not quantum resistant; to be replaced with hash-based commitments.
- **Account Abstraction (native, not ERC-4337)**: Smart contract wallets with multisig, social recovery and batched transactions. Gas sponsorship is disabled pending a consensus-level redesign.
- **Privacy Layer (experimental, off by default)**: Groth16 zk-SNARKs on BN254, behind the `privacy` cargo feature. Not quantum resistant.
- **Parallel EVM Execution**: Multi-threaded transaction execution with conflict detection and automatic retry
- **Horizontal Sharding (off by default)**: Shard assignment and cross-shard transaction routing; `irondagd` does not enable it
- **Gossip Protocol**: Seen-set deduplication, random fanout relay, compact blocks, latency-aware routing
- **Desktop Wallet**: Tauri-based native wallet for Windows, macOS, and Linux; signs with ML-DSA-65 (default) or SLH-DSA

---

## Quick Start

### Prerequisites

- **Rust** 1.90+ ([Install](https://rustup.rs))
- **protoc** (Protocol Buffers compiler): [Install on Windows](docs/INSTALL_PROTOC.md)
- **Node.js** 20.19+ (optional, for the explorer and desktop wallet front ends)
- **Foundry** (optional, for Solidity tests): [Install Forge on Windows](docs/INSTALL_FORGE.md)

### Dev Setup

After cloning, run the setup script to enable git hooks (the pre-commit hook blocks IP addresses in staged Markdown files):

```bash
# Linux/macOS
bash scripts/setup-dev.sh

# Windows (PowerShell)
.\scripts\setup-dev.ps1
```

### Run a Node

```bash
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG/irondag-blockchain

cargo build --release
cargo run --release --bin irondagd
```

Mining is on by default (`--disable-mining` turns it off). The node prints an RPC API key at startup; send it in the `X-API-Key` header for every RPC method except a few public reads such as `eth_chainId` and `eth_blockNumber`. Set a fixed key with `--rpc-api-key` or `IRONDAG_API_KEY`.

To stop the node and free its ports:

```bash
# Windows (PowerShell)
Stop-Process -Name irondagd

# Linux/macOS
pkill irondagd
```

### Connect MetaMask (read-only)

IronDAG accepts only post-quantum transaction signatures, so MetaMask can show balances and call view functions but cannot send transactions. Use the IronDAG desktop wallet to sign. MetaMask cannot send the API key header, so it only reads from a local node started with `--rpc-no-auth` (development only).

| Setting | Value |
|---------|-------|
| Network Name | IronDAG Local |
| RPC URL | `http://localhost:8546` |
| Chain ID | `11567` |
| Currency Symbol | `IDAG` |

### CLI Reference

**Network & Discovery:**
- `--port <PORT>`: P2P port, UDP/QUIC (default: 8080)
- `--rpc-port <PORT>`: JSON-RPC port (default: 8546)
- `--rpc-bind <IP>`: JSON-RPC listen address (default: 127.0.0.1; use 0.0.0.0 to expose it, ideally behind TLS)
- `--bootstrap-peer <ADDR>`: Initial peer (IP:PORT)
- `--advertise <ADDR>`: Public address for P2P handshake
- `--max-peers <N>`: Peer limit (default: 50)

**Mining:**
- `--miner-address <HEX>`: Coinbase for mined blocks; every node pays block rewards here, so use your wallet's post-quantum address (40 hex chars, optional 0x prefix)
- `--disable-mining` (alias `--no-mining`): Start without mining (mining is on by default)
- `--single-stream`: Mine Stream A only
- `--enable-stream-c`: Ignored. Stream C had no proof of work and is no longer mined.

**Security & TLS:**
- `--tls-cert <PATH>`: TLS certificate for HTTPS RPC
- `--tls-key <PATH>`: TLS private key
- `--rpc-api-key <KEY>`: Fixed RPC API key (also `IRONDAG_API_KEY`)
- `--rpc-no-auth`: Disable RPC authentication (development only; the node refuses to start with it on a non-loopback `--rpc-bind`)
- `--data-dir <PATH>`: Blockchain data directory (default: `data`; relative paths only)

**Chain Configuration:**
- `--chain-id <ID>`: EIP-155 chain ID (default: 11567)
- `--genesis-file <PATH>`: Genesis file (JSON or TOML) with signed post-quantum allocations; see [Getting Started](wiki/Getting-Started.md#genesis-allocations)
- `--config <PATH>`: Load settings from a TOML file

Run `irondagd --help` for the full reference.

---

## Project Structure

```
IronDAG/
├── irondag-blockchain/     # Rust blockchain node
│   └── src/
│       ├── bin/node.rs     # irondagd node binary
│       ├── blockchain/     # Core blockchain logic
│       ├── consensus/      # GhostDAG consensus
│       ├── evm/            # EVM integration (SputnikVM)
│       ├── mining.rs       # BraidCore mining (Stream A + B)
│       ├── pow.rs          # Blake3 and B3MemHash proof of work
│       ├── network/        # P2P networking (QUIC, TLS 1.3 hybrid X25519MLKEM768)
│       ├── sharding/       # Horizontal sharding
│       ├── security/       # Rule-based fraud detection
│       └── rpc/            # gRPC servers and RPC rate limiting (JSON-RPC is rpc.rs)
├── irondag-explorer-frontend/  # React+Vite block explorer
├── irondag-desktop/        # Tauri desktop wallet
├── contracts/              # Solidity smart contracts
├── brand-assets/           # Logos, banners, icons
└── docs/                   # Documentation
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [Whitepaper](IronDAG_WHITEPAPER.md) | Technical vision and architecture |
| [Tokenomics](TOKENOMICS.md) | $IDAG economics: 10B supply, 70/30 split, BraidCore emission, fee burn |
| [API Reference](wiki/API-Reference.md) | JSON-RPC API (`eth_` and `irondag_` namespaces) |
| [Getting Started](wiki/Getting-Started.md) | Building and running a node |
| [PQ Threat Model](docs/POST_QUANTUM_THREAT_MODEL.md) | Post-quantum coverage and open design items |
| [Security Policy](SECURITY.md) | Reporting vulnerabilities |
| [Wiki](wiki/Home.md) | Full documentation |

---

## Testnet

The public testnet is retired and a relaunch with post-quantum-only signatures is in progress. There is no public RPC endpoint or explorer right now. When it ran, it was a two-node network with both BraidCore streams active:

| Component | Details |
|-----------|---------|
| **Nodes** | Primary miner + sync node |
| **Explorer** | Offline while the testnet is retired |
| **Faucet** | Disabled in the node |
| **P2P Transport** | QUIC (TLS 1.3, hybrid X25519MLKEM768 key exchange) with ML-DSA-65 peer authentication |

---

## Status

| Component | Status |
|-----------|--------|
| Core Blockchain (GhostDAG + BraidCore) | ✅ Operational on local nodes |
| Stream A Mining (Blake3) | ✅ Implemented, 10s target |
| Stream B Mining (B3MemHash) | ✅ Implemented, 5s target; not yet memory-hard (D7) |
| Consensus Difficulty (LWMA) | ✅ Set by consensus from each block's ancestry (D1) |
| EVM (SputnikVM) | ✅ evm 0.41, Shanghai rules |
| Parallel EVM Execution | ✅ Multi-threaded with conflict detection |
| Verkle State Proofs | ⚠️ Experimental, off by default; KZG on BN254 is not quantum resistant |
| P2P (QUIC, TLS 1.3 + X25519MLKEM768) | ⚠️ Hybrid post-quantum key exchange (D5-3) and ML-DSA-65 peer authentication (D5-2); per-message Ed25519 signatures remain (D5-5), peer pinning is open (D5-4) |
| JSON-RPC API | ✅ 30+ methods, irondag_ namespace, API key auth, optional TLS; faucet, sponsor-policy registration and server-side key generation disabled |
| gRPC API | ⚠️ v1 binds localhost (loopback) only; v2 experimental (`--enable-grpc-v2`), some methods unimplemented |
| MetaMask / Web3 | ⚠️ Read-only: transactions need post-quantum signatures |
| Horizontal Sharding | ⚠️ Implemented, off by default |
| Account Abstraction (native) | ✅ Wallets, multisig, social recovery, batches; gas sponsorship disabled |
| Privacy Layer | ⚠️ Feature-flagged; Groth16 on BN254 is not quantum resistant |
| ZK Proving (Stream C) | ❌ Removed: no proof of work, Stream C blocks are refused on every path |
| Block Explorer | ⏸️ No public explorer while the testnet is retired |
| Desktop Wallet | ✅ v0.2.0: ML-DSA-65 or SLH-DSA signing, encrypted keystore (format v2), auto-updater |
| External Security Audit | Pending |

> **Note:** This is alpha software. Not production-ready. Open security items are tracked in [docs/POST_QUANTUM_THREAT_MODEL.md](docs/POST_QUANTUM_THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).

---

## Tokenomics

| Metric | Value |
|--------|-------|
| **Max Supply** | 10,000,000,000 IDAG (enforced in code) |
| **Mining Emission** | 70% planned. The current node halves block rewards every 12,614,400 blocks; [TOKENOMICS.md](TOKENOMICS.md) describes a smooth monthly decay planned for mainnet |
| **Genesis (vested)** | 30%: Ecosystem 8%, IKO 7%, Team 5%, Dev 4%, Liquidity 3%, Marketing 2%, Treasury 1% |
| **TGE Circulating** | ~1.4% of supply |
| **Fee Burn** | Base-fee part of each fee burned; 50% of the remainder burned |

See [TOKENOMICS.md](TOKENOMICS.md) for full allocations, vesting schedule, and IKO details.

---

## Contributing

Contributions are welcome. Please see [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

---

## Community

- **Website**: [irondag.io](https://irondag.io) (currently a "paused, relaunch coming" notice)
- **Explorer**: offline while the testnet is retired
- **GitHub**: [RunTimeAdmin/IronDAG](https://github.com/RunTimeAdmin/IronDAG)
- **Contact**: [GitHub issues](https://github.com/RunTimeAdmin/IronDAG/issues)

---

## License

Business Source License 1.1. See [LICENSE](LICENSE).

Converts to Apache License 2.0 on April 1, 2030 (or four years after a version's first public release, if that comes first).

**Copyright © 2024-2026 IronDAG**

---

<div align="center">

**Built with Rust** | **EVM Compatible** | **Post-Quantum Signatures**

</div>

---

*Created by David Cooper, CCIE #14019*
