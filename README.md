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

> **Testnet only.** There is no mainnet and no $IDAG to buy, and testnet coins have no value. This is alpha software and has not had an external security audit.

Kaspa orders its BlockDAG with the same GHOSTDAG rule but signs with Schnorr and ECDSA over secp256k1, which a large quantum computer breaks. IronDAG pays for the switch in bytes. An ML-DSA-87 transfer is about 7.4 KB, and 7.2 KB of that is the signature and public key. A 4 MiB block holds about 560 of them, so the chain tops out near 170 transfers a second. On the two-node testnet the best 30 seconds so far mined 132 a second, and the longest run held about 63 ([load tests](docs/testnet/LOAD_TEST.md)).

An Ethereum wallet's transaction gets refused before the node decodes it:

```jsonc
// request: any raw ECDSA transaction, as MetaMask sends it
{"jsonrpc": "2.0", "method": "eth_sendRawTransaction", "params": ["0xf86c"], "id": 1}

// reply
{"jsonrpc": "2.0", "error": {"code": -32004, "message": "IronDAG accepts only post-quantum signatures: sign with an IronDAG wallet and send the transaction with irondag_sendRawTransaction"}, "id": 1}
```

Under that sit GHOSTDAG k-cluster ordering (k = 24), BraidCore mining with a Blake3 stream and a memory-hard Argon2d stream, and a Shanghai-rules EVM through SputnikVM. MetaMask can read state but cannot send. Contracts that call `ecrecover` still trust ECDSA and get no quantum protection, as the [threat model](docs/POST_QUANTUM_THREAT_MODEL.md) says. The [adversarial testnet program](docs/testnet/ADVERSARIAL.md) invites outside nodes to attack the chain, with public credit for findings.

```bash
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG/irondag-blockchain && cargo run --release --bin irondagd   # needs protoc, see Quick start
```

## At a glance

| | |
|---|---|
| **Chain ID** | 11569 (era 4, the public testnet since 12 December 2026) |
| **Consensus** | GHOSTDAG k-cluster colouring (Fork 3; k = 24 from era 4): red blocks keep their transactions but mint nothing and add no work. BlockDAG with parallel block production; fork choice by blue work, committed in every header |
| **Mining** | BraidCore: Stream A (Blake3) and Stream B (Argon2d, 64 MiB), both CPU |
| **Signatures** | Post-quantum only: ML-DSA-87 (FIPS 204, CNSA 2.0, default from era 4), ML-DSA-65 (FIPS 204), SLH-DSA-SHA2-192s (FIPS 205) or, opt-in from Fork 3, SQIsign level III (NIST round 3, not yet a standard; testnet only, see below) |
| **P2P** | QUIC over TLS 1.3 with ML-KEM-1024 key exchange and AES-256-GCM only; peers authenticated with ML-DSA-87 node keys |
| **Smart contracts** | EVM via SputnikVM (evm 0.41, Shanghai opcodes); precompiles 0x01 to 0x09, no 0x0a (KZG, Cancun); BLOCKHASH and PREVRANDAO read the selected-parent chain, so they differ from Ethereum |
| **Supply** | $IDAG, cap 2,500,000,000, enforced from Fork 7 on, which has no start height yet; see [Supply](#supply) |

---

## Public testnet

The testnet has run since 6 December 2026 as two always-on nodes. Watch it on the [block explorer](https://explorer.irondag.io).

- Since 12 December 2026 it runs era 4 (chain ID 11569, genesis `0x71279f33…3069`): GHOSTDAG k-cluster colouring with k = 24, ML-DSA-87 block headers and node identities, ML-KEM-1024 and AES-256-GCM on P2P, Fork 4's Shanghai EVM rules, EIP-6780 SELFDESTRUCT and a state digest in every header. The nodes run image `testnet56`, built from main 8b0bd87, with their data in redb. Fork 5 starts at block 525,000, around 5 January 2027 at today's pace: a node of your own needs a build from main 924c32f or later before then. Fork 6 follows at block 1,000,000, around 27 January, and needs main 552d672 or later (see the [changelog](CHANGELOG.md)).
- **No more planned resets.** Before era 4 the testnet restarted from genesis at each consensus fork. From the era-4 genesis it doesn't: consensus changes ship as forks activated at a block height, and any reset gets a public post-mortem. See the [testnet policy](docs/testnet/POLICY.md) and the [incidents](docs/testnet/incidents/README.md).
- **Attack it.** The [adversarial testnet program](docs/testnet/ADVERSARIAL.md) invites outside nodes and attacks (orphan floods, bad Stream B blocks, reorg attempts and more), with public credit for participants and findings. Status, counters and peer addresses are on the [status page](https://explorer.irondag.io/status).
- **Load tested.** On 14 December 2026 (run 5) the two nodes mined ML-DSA-87 transfers at up to 132 a second over 30 s, with every accepted transfer mined. The ceiling from the block limits is about 170 a second. Method, results and limits are in [LOAD_TEST.md](docs/testnet/LOAD_TEST.md).
- There is no faucet. The node refuses faucet requests; you get testnet coins by mining.
- The explorer's RPC is read-only: it answers public read methods and refuses everything that needs an API key.

The deployment files (nginx site and node compose files) are in [deploy/public-testnet](deploy/public-testnet).

---

## How it works

### BraidCore mining

Two independent proof-of-work streams reference each other's blocks as parents, and GhostDAG-style ordering puts them into one history. From Fork 3 the k-cluster rule colours a block red when more than k blue blocks were mined in parallel with it (k = 16 in era 3, 24 from era 4). A red block's transactions still apply, but it earns no reward and adds no work, so mining in parallel on purpose does not pay.

| Stream | Algorithm | Target block time | Reward |
|--------|-----------|-------------------|--------|
| **Stream A** | Blake3 | ~10 seconds | 50 IDAG |
| **Stream B** | Argon2d (64 MiB, 1 pass) | ~5 seconds | 25 IDAG |

- Both streams run by default; `--single-stream` mines Stream A only.
- Difficulty is a consensus rule (design item D1). It is the expected number of hashes, set by an LWMA over the stream's recent blocks in the block's ancestry, so miners cannot choose it.
- Stream B is memory-hard (Argon2d, 64 MiB per hash), GPU-mineable, not ASIC-proof. It replaced B3MemHash, which ran in constant memory (D7). Why and how: [docs/STREAM_B_ARGON2D.md](docs/STREAM_B_ARGON2D.md).
- Block rewards halve every 12,614,400 block numbers (about 1.6 years), and every 31,536,000 (about 4 years) from Fork 7 on.
- Stream C (no proof of work) is removed: its blocks are refused on every path and the node does not mine it.

### Fork choice

Since Fork 1 (6 December 2026), a node follows the branch with the most total work behind it, counting the whole past, not just the selected chain.

- A block's own work is its difficulty times its stream's weight: 1 for Stream A, 1,000,000 for Stream B. On a CPU one Argon2d hash costs about 110,000 Blake3 hashes. GPUs gain far more on Blake3 than on Argon2d, so on the hardware an attacker would use one Argon2d hash costs about 0.8 to 5 million Blake3 hashes; the weight is set from that, not from the honest CPU.
- Each block header commits to its cumulative work. Every node recomputes it before accepting the block and refuses a mismatch.
- A merge set is limited to 100 blocks and a merge depth of 200 block numbers.
- Design, measurements and open questions: [docs/D3C_FORK_CHOICE_REVIEW.md](docs/D3C_FORK_CHOICE_REVIEW.md).

### Post-quantum security

- **Transactions:** consensus accepts only ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s or SQIsign level III signatures; ECDSA and Ed25519 are rejected.
- **SQIsign is testnet only.** It stays off any mainnet until two things are true: NIST has standardized it, and a signing implementation is constant time. Its concrete security is still being revised (the v3.0 specification enlarged its primes after a 2026 attack), and wallets, the least controlled machines in the system, do its signing. Value-bearing accounts use ML-DSA-65 or SLH-DSA. See `docs/POST_QUANTUM_THREAT_MODEL.md`.
- **Blocks:** every non-genesis block carries its miner's post-quantum signature (nodes sign with ML-DSA-87, the only scheme headers accept).
- **Peers:** each node has a persistent ML-DSA-87 identity key and proves it on the first stream of every connection (D5-2).
- **Transport:** the TLS 1.3 key exchange is ML-KEM-1024 (FIPS 203) and the cipher AES-256-GCM, with no fallback, so recorded P2P traffic stays protected against a future quantum computer (era 4; D5-3 used the X25519MLKEM768 hybrid).
- **Messages:** gossip and sync carry no signatures of their own; the authenticated connection covers them (D5-5).

The [post-quantum threat model](docs/POST_QUANTUM_THREAT_MODEL.md) lists what is and is not covered.

### Other features

- **EVM:** deploy and call Solidity contracts. Transactions in a block run one after another; their signatures are checked in parallel. Transactions need a post-quantum signature, so MetaMask and other ECDSA wallets can read state but cannot send. Precompiles 0x01 to 0x09 (ecrecover, sha256, ripemd160, identity, modexp, bn256 add/mul/pairing, blake2f) follow Ethereum's Shanghai rules and gas costs. 0x0a (KZG point evaluation) is Cancun and is not registered, so a call to it acts like a call to an empty account. BASEFEE and COINBASE return the block header's base fee and coinbase. BLOCKHASH(n) returns the hash of the block numbered n on the executing block's selected-parent chain, for the 256 numbers below its own. A block's number is its highest parent's plus one, so numbers can skip along that chain: a number with no block on it returns 0, as does any number outside the window. PREVRANDAO is keccak256("IronDAG-prevrandao" || selected parent hash). It is known before the block is mined and a miner can steer it by choosing parents, so contracts must not use it as randomness.
- **Gossip:** seen-set deduplication, random fanout relay, compact blocks, latency-aware routing.
- **Desktop wallet:** Tauri app for Windows, macOS and Linux that signs with ML-DSA-87 (default), ML-DSA-65, SLH-DSA or SQIsign level III (experimental, testnet only).
- **Fees:** the base-fee part of each fee is burned; of the rest, half is burned and half goes to the block's coinbase.
- **Removed:** Verkle state proofs, which no node build switched on and whose proofs checked nothing.
- **Removed in network era 4:** the privacy layer (Groth16 on BN254), the privacy pool, gas sponsorship and horizontal sharding. None was switched on in a node build.

---

## Quick start

### Prerequisites

- **Rust** 1.100.1, pinned in `rust-toolchain.toml`; rustup picks it up ([install](https://rustup.rs))
- **protoc** (Protocol Buffers compiler): [install on Windows](docs/INSTALL_PROTOC.md)
- **Node.js** 20.19+ (optional, for the explorer and desktop wallet front ends)

### Dev setup

After cloning, run the setup script to enable the git hooks (the pre-commit hook blocks IP addresses in staged Markdown files):

```bash
# Linux/macOS
bash scripts/setup-dev.sh

# Windows (PowerShell)
.\scripts\setup-dev.ps1
```

### Run a node

```bash
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG/irondag-blockchain

cargo build --release
cargo run --release --bin irondagd
```

Mining is on by default (`--disable-mining` turns it off). The node prints an RPC API key at startup; send it in the `X-API-Key` header for every RPC method except a few public reads such as `eth_chainId` and `eth_blockNumber`. Set a fixed key with `--rpc-api-key` or `IRONDAG_API_KEY`.

A data directory written by a node from before Fork 1 is refused at startup. Delete it and resync from genesis.

The first start of a build that uses storage format 4 changes the data directory from format 3, and older builds then refuse it. Copy the directory before you update if you may want to go back.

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
- `--enable-stream-c`: ignored; Stream C had no proof of work and is no longer mined

**Security and TLS:**
- `--tls-cert <PATH>`: TLS certificate for HTTPS RPC (relative paths only, like `--data-dir`; the TOML config's `tls_cert` takes any path)
- `--tls-key <PATH>`: TLS private key (relative paths only; the TOML config's `tls_key` takes any path)
- `--rpc-api-key <KEY>`: fixed RPC API key, at least 32 characters (also `IRONDAG_API_KEY`)
- `--rpc-no-auth`: disable RPC authentication (development only; the node refuses to start with it on a non-loopback `--rpc-bind`)
- `--data-dir <PATH>`: blockchain data directory (default: `data`; relative paths only)

**Chain configuration:**
- `--chain-id <ID>`: EIP-155 chain ID (default: 11569). A data directory keeps the chain ID it was first run with, and the node refuses to start on it with another
- `--fork5-height <N>`: rehearse the next consensus fork at block N on a private chain (refused on chain 11569)
- `--fork6-height <N>`: rehearse the fork after it at block N, at or above the Fork 5 height (refused on chain 11569)
- `--fork7-height <N>`: rehearse Fork 7, which has no public height yet, at block N, at or above the Fork 6 height (refused on chain 11569)
- `--genesis-file <PATH>`: genesis file (JSON or TOML) with signed post-quantum allocations; see [Getting Started](wiki/Getting-Started.md#genesis-allocations)
- `--genesis-hash <HEX>`: expected genesis block hash; the node refuses to start if the genesis it builds or has stored differs (the hash is logged at startup as `GENESIS HASH`)
- `--config <PATH>`: load settings from a TOML file

Run `irondagd --help` for the full reference.

---

## Status

| Component | Status |
|-----------|--------|
| Core blockchain (BlockDAG + BraidCore) | ✅ Running on the public testnet |
| Stream A mining (Blake3) | ✅ 10 s target |
| Stream B mining (Argon2d) | ✅ 5 s target; memory-hard, not ASIC-proof (D7) |
| Consensus difficulty (LWMA) | ✅ Set by consensus from each block's ancestry (D1) |
| Fork choice | ✅ Blue work, Stream B weighted, committed in the header. Fork 3 k-cluster colouring (red blocks mint nothing), live on the testnet since 9 December 2026, with k = 24 from era 4 (set from the 24-hour 3-node run) |
| EVM (SputnikVM) | ⚠️ evm 0.41, Shanghai opcodes, parallel execution, precompiles 0x01 to 0x09; block-context opcodes differ from Ethereum |
| P2P (QUIC, TLS 1.3 + ML-KEM-1024) | ⚠️ ML-KEM-1024 key exchange with AES-256-GCM (era 4) and ML-DSA-87 peer authentication (D5-2), no Ed25519 left on the wire (D5-5), and peers can be pinned to their node ID (D5-4) |
| JSON-RPC API | ✅ 30+ methods, `irondag_` namespace, API key auth, optional TLS; faucet and server-side key generation disabled |
| gRPC API | ⚠️ v1 binds loopback only; v2 experimental (`--enable-grpc-v2`) |
| MetaMask / Web3 | ⚠️ Read-only: transactions need post-quantum signatures |
| Block explorer | ✅ Public at [explorer.irondag.io](https://explorer.irondag.io) |
| Desktop wallet | ✅ v0.2.2: ML-DSA-87 (default), ML-DSA-65, SLH-DSA or SQIsign signing, encrypted keystore (format v2) |
| External security audit | Pending |

Open security items are tracked in the [threat model](docs/POST_QUANTUM_THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).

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
│       ├── security/           # Rule-based fraud detection
│       └── rpc/                # gRPC servers and RPC rate limiting (JSON-RPC is rpc.rs)
├── irondag-explorer-frontend/  # React + Vite block explorer
├── irondag-desktop/            # Tauri desktop wallet
├── deploy/public-testnet/      # Public testnet nginx and node compose files
├── brand-assets/               # Logos, banners, icons
└── docs/                       # Design reviews, threat model, operations
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [Consensus specification](SPEC.md) | Every era-4 consensus rule, with its code, its test and known-answer vectors |
| [Whitepaper](IronDAG_WHITEPAPER.md) | Original design; parts are being revised |
| [Getting Started](wiki/Getting-Started.md) | Building and running a node |
| [API Reference](wiki/API-Reference.md) | JSON-RPC API (`eth_` and `irondag_` namespaces) |
| [PQ Threat Model](docs/POST_QUANTUM_THREAT_MODEL.md) | Post-quantum coverage and open design items |
| [Fork choice review](docs/D3C_FORK_CHOICE_REVIEW.md) | Fork 1 and Fork 3 design and measurements |
| [QUIC sync operations](docs/QUIC_SYNC_OPERATIONS.md) | P2P transport and sync for node operators |
| [Node identity key](docs/NODE_KEY.md) | Backing up, restoring and changing a node's key |
| [Reproducible builds](REPRODUCIBLE_BUILDS.md) | Rebuilding a release and checking its signature |
| [Security Policy](SECURITY.md) | Reporting vulnerabilities |
| [Wiki](wiki/Home.md) | Full documentation |

---

## Supply

The cap is 2,500,000,000 $IDAG, genesis allocations included. The node enforces it from Fork 7 on, which has no start height yet ([SPEC.md](SPEC.md), RWD-5). `irondag_getDagStats` reports the coins issued so far.

---

## How this code is written

Most of IronDAG's code and documentation is written with an AI coding assistant, Claude Code (Anthropic), working under the maintainer's direction. Of the 202 non-merge commits on `main` up to 9 December 2026, 192 carry a `Co-Authored-By: Claude ...` trailer naming the model that helped. Every AI-assisted commit keeps that trailer.

What that means for anyone relying on the code:

- **One maintainer.** One person chooses each change and merges every pull request. A second maintainer is a roadmap item (4.6) and not in place yet.
- **Tests, not trust.** AI-written code can be wrong in confident ways. The rule for consensus, cryptography and networking changes is a test that pins the new behaviour, and CI runs formatting, clippy and the test suite on every pull request.
- **No outside audit yet.** Treat the node as unaudited testnet software (see Status). Report problems as described in [SECURITY.md](SECURITY.md).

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
