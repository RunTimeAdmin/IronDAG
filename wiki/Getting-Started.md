# Getting Started

Guide to setting up and running an IronDAG node.

This guide runs a local node. The public testnet has a [block explorer](https://explorer.irondag.io); to join it, see the [testnet docs](https://github.com/RunTimeAdmin/IronDAG/tree/main/docs/testnet).

---

## Prerequisites

### System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 4 cores | 8+ cores |
| RAM | 8 GB | 16+ GB |
| Storage | 50 GB SSD | 200+ GB NVMe |
| Network | 10 Mbps | 100+ Mbps |

### Software Requirements

| Software | Version | Purpose |
|----------|---------|---------|
| Rust | 1.100.1, which `rustup` installs by itself from `rust-toolchain.toml` | Compilation |
| protoc | any recent | gRPC code generation at build time |
| Node.js | 20.19+ | Explorer and desktop wallet front ends (optional) |

### Platform-Specific

**Windows:**
- Visual Studio Build Tools 2022
- C++ build tools and Windows SDK

**Linux:**
```bash
sudo apt install build-essential libssl-dev pkg-config
```

**macOS:**
```bash
xcode-select --install
```

---

## Installation

### 1. Install Rust

```bash
# Linux/macOS
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Windows
# Download from https://www.rust-lang.org/tools/install
```

### 2. Clone Repository

```bash
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG
```

Enable the repository's git hooks (the pre-commit hook blocks IP addresses in staged Markdown files):

```bash
# Linux/macOS
bash scripts/setup-dev.sh

# Windows (PowerShell)
.\scripts\setup-dev.ps1
```

### 3. Install Protocol Buffers (for gRPC)

**Windows:**
```powershell
# Download from https://github.com/protocolbuffers/protobuf/releases
# Add to PATH
```

**Linux:**
```bash
sudo apt install protobuf-compiler
```

**macOS:**
```bash
brew install protobuf
```

### 4. Build

```bash
cd irondag-blockchain
cargo build --release
```

The node binary is `irondagd` (`target/release/irondagd`).

---

## Running a Node

### Quick Start

```bash
cd irondag-blockchain
cargo run --release --bin irondagd
```

Mining is on by default. Pass `--disable-mining` (or `--no-mining`) to run without mining, or `--single-stream` to mine Stream A only.

At startup the node prints an RPC API key. Send it in the `X-API-Key` header for every RPC method except a few public reads such as `eth_chainId` and `eth_blockNumber`. The key changes on every restart unless you set one of at least 32 characters with `--rpc-api-key <KEY>` or the `IRONDAG_API_KEY` environment variable. `--rpc-no-auth` turns authentication off; use it for local development only.

### With Configuration

Create `config.toml`. Keys sit at the top level (no sections). Most have the name of a CLI flag, with underscores, but some flags have no key or a slightly different one (`cors_origins`, `bootstrap_peers`, `quic_idle_timeout_secs`). The node logs a warning for each key it doesn't know and ignores it, so look for `[config] ignoring` in the log after a change:

```toml
data_dir = "data"
port = 8080
rpc_port = 8546
cors_origins = ["http://localhost:3000"]
disable_mining = false
bootstrap_peers = []
```

Run with config:

```bash
cargo run --release --bin irondagd -- --config config.toml
```

CLI flags override values from the file. Paths for `--config`, `--data-dir` and other file options may be full or relative, but may not contain `..`. Paths in the config file itself are used as written, so an absolute `tls_cert` or `tls_key` goes there; an empty one stops the node at start. So does any value the matching flag would refuse, such as a `db_cache_mb` outside 1 to 65536 or a peer that isn't `IP:PORT`.

### Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `--config` | TOML config file path | None |
| `--data-dir` | Data directory | `data` |
| `--port` (alias `--p2p-port`) | P2P port (UDP/QUIC) | 8080 |
| `--rpc-port` | JSON-RPC port | 8546 |
| `--rpc-bind` | JSON-RPC listen address | 127.0.0.1 |
| `--disable-mining` (alias `--no-mining`) | Run without mining | mining on |
| `--single-stream` | Mine Stream A only | off |
| `--miner-address` | Coinbase for mined blocks: every node pays rewards here, so use your wallet's post-quantum address (40 hex chars) | placeholder `0x0101...01`, which no one controls |
| `--bootstrap-peer` | Peer to connect to at startup (IP:PORT, repeatable) | none |
| `--advertise` | Address other nodes should dial (IP:PORT) | the machine's own IP and the P2P port |
| `--public-ip` | The same, given as an IP alone; the P2P port is added | none |
| `--try-stun` | Without `--advertise`, asks Google's STUN server for the machine's public IP at startup | off |
| `--rpc-api-key` | Fixed RPC API key (at least 32 characters) | random per start |
| `--db-cache-mb` | Database cache in MB, 1 to 65536 | 256 |
| `--db-flush-ms` | How often writes are made durable, in ms; a crash can lose what came after the last one | 200 |

Run `irondagd --help` for the full list. Log verbosity is set with the `RUST_LOG` environment variable: `irondag=debug` for more from the node, `irondag=warn` for less. By default the node logs at `info`, and errors only from its libraries.

### Genesis Allocations

The default genesis pre-funds no one. To pre-fund accounts, pass `--genesis-file` with a JSON (`.json`) or TOML file containing `chain_id`, `timestamp` (0 for the fixed IronDAG genesis time) and `allocations`. Each allocation must prove its address belongs to a post-quantum key: it lists the owner's ML-DSA-65, ML-DSA-87 or SLH-DSA public key and a signature over the chain ID, address and balance. The node refuses to start if any allocation fails that check, if the file does not parse, or if its `chain_id` differs from `--chain-id`. The genesis block commits to the allocations, so nodes with different allocations do not peer.

Create an entry with the `genesis_alloc` tool. It reads the account's 32-byte ML-DSA seed as hex on stdin and prints the allocation as JSON. Pass `--scheme ml-dsa-87` for an ML-DSA-87 wallet key; the default is ml-dsa-65, and the same seed gives a different address under each:

```bash
cargo run --release --bin genesis_alloc -- 1000000000000000000000 --chain-id 11569 < seed.hex
```

Balances are in base units (1 IDAG = 10^18) and are written as strings, since they exceed JSON and TOML integer limits.

### Ports

| Port | Service | Bind |
|------|---------|------|
| 8080 (UDP) | P2P (QUIC) | all interfaces |
| 8546 (TCP) | JSON-RPC and `/metrics` | localhost (loopback) unless `--rpc-bind` is set |
| 9546 (TCP) | gRPC v1 (RPC port + 1000) | localhost (loopback) only |

If the RPC port is taken, the node does not start: stop whatever holds it (often an older node) or pick another port.

---

## Verify Node is Running

### Check RPC

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
```

Expected response:
```json
{"jsonrpc":"2.0","result":"0x2d31","id":1}
```

### Check Block Height

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
```

Other methods need the API key:

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <key printed at startup>" \
  -d '{"jsonrpc":"2.0","method":"irondag_getNodeStatus","params":[],"id":1}'
```

---

## Connect MetaMask (read-only)

IronDAG accepts only post-quantum transaction signatures (ML-DSA, SLH-DSA or SQIsign). MetaMask signs with ECDSA, so it can read state but cannot send transactions. MetaMask also cannot send the API key header, so it only works against a local node started with `--rpc-no-auth`.

1. Open MetaMask
2. Click network dropdown → "Add Network"
3. Enter settings:

| Setting | Value |
|---------|-------|
| Network Name | IronDAG Local |
| RPC URL | http://localhost:8546 |
| Chain ID | 11569 |
| Currency Symbol | IDAG |

4. Click "Save"

---

## Sending Transactions

Consensus rejects ECDSA and Ed25519 transaction signatures. Tools that sign with secp256k1 keys (ethers.js wallets, Foundry `--private-key`, MetaMask) can call view functions through `eth_call`, but their transactions are rejected.

Sign transactions with the desktop wallet in `irondag-desktop/`. It signs with ML-DSA-87 by default, ML-DSA-65, SLH-DSA, or experimentally SQIsign level III, and stores keys in an encrypted keystore (format 3): 32-byte seeds, or SQIsign's 417-byte secret key, and talks to a local node on RPC port 8546 by default.

The node does not generate, store or sign with your keys: `irondag_generatePqAccount`, `irondag_exportPqKey`, `irondag_importPqKey` and `irondag_createPqTransaction` are disabled, and so is the faucet.

---

## Running Tests

### Unit Tests

```bash
cd irondag-blockchain
cargo test
```

### Integration Tests

```bash
cargo test --test integration_test
```

---

## Monitoring

### Prometheus Metrics

Metrics are served on the RPC port at `http://localhost:8546/metrics`. They need the node's API key, as an `X-API-Key` header or as `Authorization: Bearer <key>`.

### Grafana Dashboards

Pre-built dashboards in `grafana/dashboards/`:

- `irondag-overview.json` - System overview
- `irondag-mining.json` - Mining stats
- `irondag-network.json` - Network stats
- `irondag-transactions.json` - Transaction metrics
- `irondag-adversarial.json` - Refused blocks, orphans, reorgs and banned peers

Start the node with `--rpc-bind 0.0.0.0` and a fixed API key, so Prometheus can read it from its container. Keep TCP port 8546 closed to other machines in your firewall. Then:

```bash
cd grafana
IRONDAG_API_KEY=<node API key> GRAFANA_ADMIN_PASSWORD=<choose a password> docker compose up -d
```

Access Grafana at `http://localhost:3001` and Prometheus at `http://localhost:9090`. The [Grafana guide](https://github.com/RunTimeAdmin/IronDAG/blob/main/grafana/README.md) has the PowerShell commands and what to do when a panel is empty.

---

## Troubleshooting

### Port Already in Use

The node stops if its P2P or RPC port is taken. Another node still running is the usual reason. Stop it, or give this one other ports with `--port` and `--rpc-port`.

Check what's using a port:
```bash
# Windows
netstat -ano | findstr :8546

# Linux/macOS
lsof -i :8546
```

### Node Won't Start

1. **Kill leftover node processes:**
   ```bash
   # Windows
   taskkill /F /IM irondagd.exe
   
   # Linux/macOS
   pkill irondagd
   ```

2. **Read the last lines of the log.** They usually name the problem, such as a port in use or a bad option.

3. **Rebuild:**
   ```bash
   cargo clean
   cargo build --release
   ```

4. **Sync again from nothing.** Only if the log says the database is damaged. Rename the data directory, don't delete it: `node_pq_key` in it is the node's identity, and other nodes may expect that ID.
   ```bash
   mv data data.old
   mkdir -m 700 data
   cp -p data.old/node_pq_key data/
   ```
   The node downloads the chain from its peers. A chain that only this node had is gone unless you go back to `data.old`.

### RPC Timeout

The node uses fine-grained locking. If you experience timeouts:

1. Check CPU/memory usage
2. Reduce mining load with `--single-stream` or `--disable-mining`
3. Check for network issues

### Build Errors

**Windows MSVC errors:**
- Install Visual Studio Build Tools 2022
- Select "C++ build tools" and "Windows SDK"

**Linux missing dependencies:**
```bash
sudo apt install build-essential libssl-dev pkg-config
```

---

## Directory Structure

After running, the data directory (default `data/`) holds:

```
data/
├── irondag.redb           # Blocks, state, contracts and storage in one database file
├── db.lock                # Lock file that stops two nodes sharing a directory
├── peers.json             # Known peers
├── node_pq_key            # P2P node identity key (ML-DSA-87 seed; the node ID)
├── snapshots/             # What irondag_createSnapshot saved, if you used it
└── node.err               # Error log (normal logs go to stdout)
```

---

## Next Steps

- [API Reference](API-Reference) - JSON-RPC documentation
- [Architecture Overview](Architecture-Overview) - System design
- [Module Reference](Module-Reference) - Module documentation
