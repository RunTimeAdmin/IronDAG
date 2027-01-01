# IronDAG

<div align="center">

![IronDAG Logo](brand-assets/logos/irondag_project_logo.png)

**Post-Quantum Layer 1 BlockDAG**

[![License: BUSL-1.1](https://img.shields.io/badge/License-BUSL--1.1-lightgrey.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.100.1-orange.svg)](https://www.rust-lang.org/)
[![EVM](https://img.shields.io/badge/EVM-SputnikVM%2C_Shanghai-blue.svg)](#other-features)
[![Chain ID](https://img.shields.io/badge/Chain%20ID-11569-purple.svg)](https://irondag.io)
[![Status](https://img.shields.io/badge/Status-Public_testnet_(alpha)-orange.svg)](https://explorer.irondag.io)

[Website](https://irondag.io) &nbsp;|&nbsp; [Block explorer](https://explorer.irondag.io) &nbsp;|&nbsp; [Whitepaper](IronDAG_WHITEPAPER.md) &nbsp;|&nbsp; [Wiki](wiki/Home.md)

</div>

---

IronDAG is a BlockDAG Layer 1 where transactions, block headers, peer identities and the P2P key exchange are all post-quantum. Consensus refuses ECDSA and Ed25519 signatures, and the QUIC link between nodes offers ML-KEM-1024 as its only key exchange, with no classical fallback.

> **Testnet only.** There is no mainnet and no $IDAG to buy, and testnet coins have no value. This is alpha software without an external security audit, so don't use it for anything of value.

It orders blocks with GHOSTDAG (k = 24), mines them in two CPU streams (Blake3 and a memory-hard Argon2d), and runs Solidity contracts under Ethereum's Shanghai rules. An ML-DSA-87 transfer is about 7.4 KB, signature and public key included. A 4 MiB block holds about 560 of them, which puts the ceiling near 170 transfers a second. The most measured so far is 132 a second over 30 seconds ([load tests](docs/testnet/LOAD_TEST.md)).

Transactions need a post-quantum signature, so sign with the IronDAG wallet. The node refuses one from an Ethereum wallet:

```jsonc
// request: any raw ECDSA transaction, as MetaMask sends it
{"jsonrpc": "2.0", "method": "eth_sendRawTransaction", "params": ["0xf86c"], "id": 1}

// reply
{"jsonrpc": "2.0", "error": {"code": -32004, "message": "IronDAG accepts only post-quantum signatures: sign with an IronDAG wallet and send the transaction with irondag_sendRawTransaction"}, "id": 1}
```

```bash
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG/irondag-blockchain && cargo run --release --bin irondagd   # needs protoc, see Quick start
```

## At a glance

| | |
|---|---|
| **Chain ID** | 11569 |
| **Consensus** | GHOSTDAG BlockDAG with k = 24; the branch with the most blue work wins |
| **Mining** | BraidCore: Stream A (Blake3) and Stream B (Argon2d, 64 MiB), both on a CPU |
| **Signatures** | ML-DSA-87 (FIPS 204, the default), ML-DSA-65 (FIPS 204), SLH-DSA-SHA2-192s (FIPS 205) and, experimentally, SQIsign level III |
| **P2P** | QUIC over TLS 1.3 with ML-KEM-1024 key exchange and AES-256-GCM; peers prove their identity with ML-DSA-87 node keys |
| **Smart contracts** | EVM with Shanghai opcodes and precompiles 0x01 to 0x09 |
| **Supply** | $IDAG, with a cap of 2,500,000,000; see [Supply](#supply) |

---

## Public testnet

Watch the chain on the [block explorer](https://explorer.irondag.io). To join it, download the newest `v0.` [release](https://github.com/RunTimeAdmin/IronDAG/releases) or [build the node](#quick-start), then start it like this:

```bash
irondagd --data-dir data --port 30480 \
  --genesis-hash 0x71279f33ab3a423b3e5bc71dcf943219d148098c0a0cb3678af724e742993069 \
  --peer <address from the status page> \
  --miner-address <your wallet address>
```

- **Peers.** The [status page](https://explorer.irondag.io/status) lists the addresses to connect to. If it has none, [open an issue](https://github.com/RunTimeAdmin/IronDAG/issues/new?title=Testnet%20participant) titled "Testnet participant" and we will send you one. If others should be able to dial your node, open its UDP port and add `--advertise <your public IP>:30480`.
- **Coins.** You get testnet coins by mining. There is no faucet.
- **Updates.** Fork 5 starts at block 525,000, around 5 January 2027, and needs release `v0.51.0-testnet` or later. Fork 6 starts at block 1,000,000, around 27 January, and needs `v0.53.0-testnet` or later. [Updating a node](docs/NODE_UPDATE.md) shows how to check yours.
- **Resets.** None are planned: your node keeps its chain and balances through a fork. See the [testnet policy](docs/testnet/POLICY.md).
- **Public RPC.** `https://explorer.irondag.io/rpc` answers public read methods. Run your own node for the rest.
- **Attack it.** The [adversarial testnet program](docs/testnet/ADVERSARIAL.md) invites you to try, with public credit for findings.

---

## How it works

### BraidCore mining

Two independent proof-of-work streams reference each other's blocks as parents, and GHOSTDAG puts them into one history. A block mined in parallel with more than 24 blue blocks turns red: its transactions still apply, but it earns no reward and adds no work.

| Stream | Algorithm | Target block time | Reward |
|--------|-----------|-------------------|--------|
| **Stream A** | Blake3 | ~10 seconds | 50 IDAG |
| **Stream B** | Argon2d (64 MiB, 1 pass) | ~5 seconds | 25 IDAG |

- A node mines both streams by default; `--single-stream` mines Stream A only.
- Each stream's difficulty follows its recent blocks. Consensus sets it, not the miner.
- Block rewards halve every 12,614,400 block numbers, about 1.6 years, and every 31,536,000, about 4 years, from Fork 7 on.

### Fork choice

A node follows the branch with the most total work behind it, counting the whole past and not just the selected chain. A block's work is its difficulty times its stream's weight: 1 for Stream A, 1,000,000 for Stream B. Every header commits to its cumulative work, and a node refuses a block whose figure is wrong. The [consensus specification](SPEC.md) has every rule.

### Post-quantum security

- **Transactions:** consensus accepts only ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s and SQIsign level III signatures.
- **Blocks:** every block after genesis carries its miner's ML-DSA-87 signature.
- **Peers:** each node has a permanent ML-DSA-87 identity key and proves it on every connection. You can pin a peer to its key with `--peer NODE_ID@IP:PORT`.
- **Transport:** the TLS 1.3 key exchange is ML-KEM-1024 (FIPS 203) and the cipher AES-256-GCM, so recorded traffic stays protected against a future quantum computer.

Use ML-DSA or SLH-DSA for your accounts. SQIsign is there to experiment with on the testnet and isn't a NIST standard. The [threat model](docs/POST_QUANTUM_THREAT_MODEL.md) says what is covered.

### Other features

- **Smart contracts:** deploy and call Solidity contracts, compiled for Shanghai or earlier. Don't use PREVRANDAO as randomness, since miners can influence it, or `ecrecover` where you need post-quantum protection. The [contract tutorial](docs/SMART_CONTRACT_TUTORIAL.md) covers these and how BLOCKHASH works on a DAG.
- **Desktop wallet:** an app for Windows, macOS and Linux that signs transactions and can start a node. See [its README](irondag-desktop/README.md).
- **APIs:** JSON-RPC with the `eth_` and `irondag_` namespaces, and gRPC on the local machine.
- **Fees:** the base fee is burned. Half of the rest is burned too, and the other half goes to the block's miner.

---

## Quick start

### Prerequisites

- **Rust** 1.100.1, pinned in `rust-toolchain.toml`; rustup picks it up ([install](https://rustup.rs))
- **protoc** (Protocol Buffers compiler): [install on Windows](docs/INSTALL_PROTOC.md)
- **On Linux**: a C compiler, `pkg-config` and the OpenSSL headers (on Debian or Ubuntu, `sudo apt install build-essential pkg-config libssl-dev protobuf-compiler`)
- **Node.js** 20.19+ (optional, for the explorer and desktop wallet front ends)

### Run a node

```bash
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG/irondag-blockchain

cargo build --release
cargo run --release --bin irondagd
```

Mining is on by default (`--disable-mining` turns it off). The node prints an RPC API key at startup; send it in the `X-API-Key` header for every RPC method except a few public reads such as `eth_chainId` and `eth_blockNumber`. Set a fixed key with `--rpc-api-key` or `IRONDAG_API_KEY`.

Copy the data directory before you update the node if you may want to go back. An older version can refuse a directory that a newer one has opened.

To stop the node and free its ports:

```bash
# Windows (PowerShell)
Stop-Process -Name irondagd

# Linux/macOS
pkill irondagd
```

### Connect MetaMask (read-only)

MetaMask can show balances and call view functions but cannot send transactions; use the IronDAG desktop wallet to sign. MetaMask cannot send the API key header, so it only reads from a local node started with `--rpc-no-auth` (development only).

| Setting | Value |
|---------|-------|
| Network Name | IronDAG Local |
| RPC URL | `http://localhost:8546` |
| Chain ID | `11569` |
| Currency Symbol | `IDAG` |

### CLI reference

**Network and discovery:**
- `--port <PORT>`: P2P port, UDP/QUIC (default: 8080)
- `--rpc-port <PORT>`: JSON-RPC port (default: 8546)
- `--rpc-bind <IP>`: JSON-RPC listen address (default: 127.0.0.1; use 0.0.0.0 to expose it, ideally behind TLS)
- `--bootstrap-peer <ADDR>`: initial peer (IP:PORT)
- `--advertise <ADDR>`: public address for the P2P handshake
- `--max-peers <N>`: peer limit (default: 50)

**Mining:**
- `--miner-address <HEX>`: coinbase for mined blocks; every node pays block rewards here, so use your wallet's post-quantum address (40 hex chars, optional 0x prefix)
- `--disable-mining` (alias `--no-mining`): start without mining
- `--single-stream`: mine Stream A only

**Security and TLS:**
- `--tls-cert <PATH>`: TLS certificate for HTTPS RPC
- `--tls-key <PATH>`: TLS private key
- `--rpc-api-key <KEY>`: fixed RPC API key, at least 32 characters (also `IRONDAG_API_KEY`)
- `--rpc-no-auth`: disable RPC authentication (development only; the node refuses to start with it on a non-loopback `--rpc-bind`)
- `--data-dir <PATH>`: blockchain data directory (default: `data`). It may be a full path, but not one with `..`, as with every path option

**Chain configuration:**
- `--chain-id <ID>`: EIP-155 chain ID (default: 11569). A data directory keeps the chain ID it was first run with, and the node refuses to start on it with another
- `--fork5-height <N>`: rehearse the next consensus fork at block N on a private chain (refused on chain 11569)
- `--fork6-height <N>`: rehearse the fork after it at block N, at or above the Fork 5 height (refused on chain 11569)
- `--fork7-height <N>`: rehearse Fork 7 at block N, at or above the Fork 6 height (refused on chain 11569)
- `--genesis-file <PATH>`: genesis file (JSON or TOML) with signed post-quantum allocations; see [Getting Started](wiki/Getting-Started.md#genesis-allocations)
- `--genesis-hash <HEX>`: expected genesis block hash; the node refuses to start if the genesis it builds or has stored differs (the hash is logged at startup as `GENESIS HASH`)
- `--config <PATH>`: load settings from a TOML file

Run `irondagd --help` for the full reference.

---

## Repository layout

```
IronDAG/
├── irondag-blockchain/         # Rust node
│   └── src/
│       ├── bin/node.rs         # irondagd node binary
│       ├── blockchain/         # Core blockchain logic
│       ├── consensus/          # DAG ordering and fork choice
│       ├── evm/                # EVM integration (SputnikVM)
│       ├── mining.rs           # BraidCore mining (Stream A + B)
│       ├── pow.rs              # Blake3 and Argon2d proof of work
│       ├── network/            # P2P networking (QUIC, TLS 1.3 ML-KEM-1024)
│       └── rpc/                # gRPC servers and RPC rate limiting (JSON-RPC is rpc.rs)
├── irondag-explorer-frontend/  # React + Vite block explorer
├── irondag-desktop/            # Tauri desktop wallet
├── deploy/public-testnet/      # Public testnet nginx and node compose files
├── brand-assets/               # Logos, banners, icons
└── docs/                       # Guides, API reference, threat model
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [Consensus specification](SPEC.md) | Every consensus rule, with its code, its test and known-answer vectors |
| [Whitepaper](IronDAG_WHITEPAPER.md) | How the chain works and what it costs |
| [Claims and evidence](docs/CLAIMS.md) | What backs each claim made here, and how it was checked |
| [Getting Started](wiki/Getting-Started.md) | Building and running a node |
| [API Reference](wiki/API-Reference.md) | JSON-RPC API (`eth_` and `irondag_` namespaces) |
| [PQ Threat Model](docs/POST_QUANTUM_THREAT_MODEL.md) | What the post-quantum design covers |
| [Contract tutorial](docs/SMART_CONTRACT_TUTORIAL.md) | Writing, deploying and calling a contract |
| [Mining guide](docs/MINING_GUIDE.md) | Setting up a miner |
| [QUIC sync operations](docs/QUIC_SYNC_OPERATIONS.md) | P2P transport and sync for node operators |
| [Updating a node](docs/NODE_UPDATE.md) | Which release a fork needs, and what to do if you missed one |
| [Node identity key](docs/NODE_KEY.md) | Backing up, restoring and changing a node's key |
| [Reproducible builds](REPRODUCIBLE_BUILDS.md) | Rebuilding a release and checking its signature |
| [Security Policy](SECURITY.md) | Reporting vulnerabilities |
| [Wiki](wiki/Home.md) | Full documentation |

---

## Supply

The cap is 2,500,000,000 $IDAG, genesis allocations included. The node enforces it from Fork 7 on, a later release ([SPEC.md](SPEC.md), RWD-5). `irondag_getDagStats` reports the coins issued so far.

---

## Contributing and contact

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

- **Questions and bugs:** [GitHub issues](https://github.com/RunTimeAdmin/IronDAG/issues)
- **Security reports:** private vulnerability reporting, see [SECURITY.md](SECURITY.md)
- **Website:** [irondag.io](https://irondag.io)

---

## License

Business Source License 1.1. See [LICENSE](LICENSE).

Converts to Apache License 2.0 on April 1, 2030 (or four years after a version's first public release, if that comes first).

The desktop app in `irondag-desktop/` is under the MIT License ([irondag-desktop/LICENSE](irondag-desktop/LICENSE)). The app runs the node, which stays under BUSL 1.1, as a separate program and does not link the node crate; only its tests build against it, as a dev-dependency.

**Copyright © 2024-2026 IronDAG**

---

*Created by David Cooper, CCIE #14019*
