# IronDAG Mining Guide

## Overview of BraidCore Mining

IronDAG implements a unique **BraidCore Mining** architecture that runs three parallel proof-of-work streams simultaneously. This design provides:

- **ASIC-friendly** mining (Stream A) for network security
- **CPU** mining (Stream B) for decentralization

A third stream, Stream C, existed in earlier versions. It had no proof of work, peers rejected its blocks, and the node no longer mines it.

Each stream operates independently with different algorithms, block times, and reward structures.

---

## Stream A: Blake3 (ASIC-Friendly)

### Algorithm Details

| Parameter | Value |
|-----------|-------|
| Algorithm | Blake3 |
| Target Block Time | 10 seconds |
| Block Reward | 50 IDAG |
| Difficulty Adjustment | Every block: LWMA over the stream's last 60 blocks |
| Hardware | ASICs, high-end CPUs |

### Purpose

Stream A provides the **base layer security** for the IronDAG network:
- ASIC-friendly algorithm ensures dedicated hardware can maximize efficiency
- 10-second blocks provide stable, predictable block production
- Higher rewards attract professional mining operations

### Mining Software

Currently, Stream A is mined internally by the node. External mining software support is planned.

### Expected Rewards

Stream A produces about 8,640 blocks a day (one every 10 seconds), shared by all Stream A miners in proportion to their hashrate. Difficulty follows the network's total hashrate, so a miner's blocks per day depend on everyone else's hardware, not only their own.

---

## Stream B: Argon2d (CPU)

### Algorithm Details

| Parameter | Value |
|-----------|-------|
| Algorithm | Argon2d (RFC 9106), 64 MiB, 1 pass, 1 lane |
| Target Block Time | 5 seconds |
| Block Reward | 25 IDAG |
| Difficulty Adjustment | Every block: LWMA over the stream's last 60 blocks |
| Hardware | CPU (GPU mining is not implemented in the node) |

Each Stream B hash is Argon2d over the block's PoW preimage with a fixed salt, filling a 64 MiB matrix and reading it in a data-dependent order. It is memory-hard: a miner needs about 64 MiB for every hash it runs at once. It is GPU-mineable and not ASIC-proof; it raises the cost of dedicated hardware rather than ruling it out. See `docs/STREAM_B_ARGON2D.md` for the parameters and the reasoning.

Each mining or verifying thread needs its own 64 MiB buffer. The node runs every Stream B hash on a fixed pool capped at 1 GiB of buffers (one worker per core, at most 16), so plan RAM for that on top of the rest of the node.

### Difficulty Adjustment

Both streams use the same consensus rule (`lwma_next_difficulty` in `src/pow.rs`). Each block's difficulty is a linearly weighted moving average of the stream's last 60 blocks in its ancestry, with recent solve times weighted more. A single solve time counts as at most 6 target times, so one late timestamp moves difficulty only so far, and difficulty never drops below the stream's starting value. A miner cannot choose a block's difficulty: peers recompute it and refuse a block that declares another value.

### Purpose

Stream B ensures **decentralized participation**:
- Runs on ordinary CPUs; no special hardware is needed
- 5-second blocks provide fast confirmation times
- Lower barrier to entry for individual miners

### Mining Backends

| Backend | Status | Description |
|---------|--------|-------------|
| CPU | ✅ Available | Multi-threaded CPU mining |
| GPU | ❌ Not implemented | `--mining-backend gpu` is accepted but mines on the CPU |
| Auto | ✅ Available | Uses the CPU until a GPU backend exists |

### CPU Mining

Enable CPU mining (default):
```bash
./node --mining-backend cpu
```

The node automatically uses all available CPU cores. To limit cores:
```bash
# Use 4 cores only
RUST_MIN_THREADS=4 ./node
```

### Expected Rewards

Stream B produces about 17,280 blocks a day (one every 5 seconds), shared by all Stream B miners in proportion to their hashrate. As with Stream A, difficulty follows the total hashrate, so blocks per day depend on the rest of the network.

---

## Stream C (removed)

Stream C had no proof of work, so peers rejected its blocks, and blocks a node mined on it split that node from the network. The node no longer mines it and refuses Stream C blocks on every path. `--enable-stream-c` is accepted and ignored, and `enable_stream_c` in a config file has no effect.

---

## Hardware Requirements

### Minimum Requirements

For running a node without mining:
- **CPU**: 4 cores
- **RAM**: 8 GB
- **Storage**: 100 GB SSD
- **Network**: 10 Mbps

### BraidCore Mining (All 3 Streams)

| Component | Recommendation |
|-----------|---------------|
| **CPU** | 16+ cores (AMD Ryzen 9, Intel i9) |
| **RAM** | 32 GB DDR4/DDR5 |
| **Storage** | 500 GB NVMe SSD |
| **Network** | 100 Mbps, low latency |
| **GPU** | Optional (for future GPU mining) |

### Single-Stream Mode (Stream A Only)

For resource-constrained environments:
- **CPU**: 4 cores
- **RAM**: 8 GB
- **Storage**: 100 GB SSD

Enable with:
```bash
./node --single-stream
```

---

## Configuration

### Enable/Disable Mining

Disable all mining (RPC-only node):
```bash
./node --disable-mining
```

### Miner Address

Set the address that receives mining rewards:

```bash
./node --miner-address 0xYourAddressHere
```

Requirements:
- 40 hex characters
- Optional 0x prefix

Example:
```bash
./node --miner-address 0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb
```

### Stream Selection

**BraidCore (default):**
```bash
./node
```

**Single-stream (Stream A only):**
```bash
./node --single-stream
```

### Mining Backend

```bash
# CPU mining (default)
./node --mining-backend cpu

# GPU mining (when available)
./node --mining-backend gpu

# Auto-select
./node --mining-backend auto
```

### TOML Configuration

```toml
[mining]
miner_address = "0x0101010101010101010101010101010101010101"
enable_stream_a = true
enable_stream_b = true
mining_backend = "cpu"
```

### Mining Pause During IBD (Initial Block Download)

A node that syncs at least 24 blocks from a peer, each giving it a heavier chain tip, is in IBD. During this phase:

- All three BraidCore mining streams (A, B, C) are **automatically paused**
- Blocks are synced from peers without interference from local mining
- Mining **automatically resumes** when sync completes, or two minutes after the last 24 such blocks
- The pause is guaranteed by `scopeguard` — mining always resumes even if sync fails

This prevents DAG tip contamination, where locally-mined blocks create divergent DAG tips that become unresolvable orphans on peer nodes.

**Log output during IBD:**
```
⏸️ [MINING] Paused during initial block download
... (sync progress) ...
▶️ [MINING] Resumed after sync complete
```

**Note:** This behavior is automatic and cannot be disabled. It only activates during IBD when the peer has 50+ more blocks than the local node.

---

## Monitoring Mining Performance

### RPC Methods

#### irondag_getMiningStatus

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"irondag_getMiningStatus","params":[],"id":1}'
```

Response:
```json
{
  "jsonrpc": "2.0",
  "result": {
    "enabled": true,
    "streams": {
      "a": { "active": true, "blocks_mined": 1234 },
      "b": { "active": true, "blocks_mined": 5678 },
      "c": { "active": false }
    }
  },
  "id": 1
}
```

#### irondag_getMiningDashboard

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"irondag_getMiningDashboard","params":[],"id":1}'
```

It takes no parameters and looks at the last 100 blocks. For each stream it gives the blocks in that sample (`blocks_in_sample`), the rate they came at per hour, the block time, the current block reward, and how many of the blocks paid this node's miner address (`blocks_mined`) with their reward (`earnings`). A block that ends up red pays nothing, and `earnings` does not include fee shares, so your balance is the exact figure.

### Node Logs

Monitor mining activity in node logs:

```bash
# With systemd
sudo journalctl -u irondag-node -f | grep -i mine

# Direct output
RUST_LOG=info ./node 2>&1 | grep -i mine
```

### DAG Statistics

```bash
curl -X POST http://localhost:8546 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"irondag_getDagStats","params":[],"id":1}'
```

---

## Rewards and Economics

### Block Rewards

| Stream | Block Time | Reward | Daily Blocks | Daily Emission |
|--------|------------|--------|--------------|----------------|
| A | 10s | 50 IDAG | 8,640 | 432,000 IDAG |
| B | 5s | 25 IDAG | 17,280 | 432,000 IDAG |
| C | 1s | Fees | 86,400 | Variable |

### Total Daily Emission

- **Stream A + B**: ~864,000 IDAG/day
- **Annual emission**: ~315 million IDAG

### Halving Schedule

Block rewards halve every 12,614,400 block numbers. The testnet adds a number about every 4 seconds, so that is about every **1.6 years**:

| Years | Stream A Reward | Stream B Reward | Daily Emission |
|-------|-----------------|-----------------|----------------|
| 0 to 1.6 | 50 IDAG | 25 IDAG | ~864,000 IDAG |
| 1.6 to 3.2 | 25 IDAG | 12.5 IDAG | ~432,000 IDAG |
| 3.2 to 4.8 | 12.5 IDAG | 6.25 IDAG | ~216,000 IDAG |

From Fork 7 on, which has no start height yet, they halve every 31,536,000 numbers, about every 4 years, and stop at the supply cap of 2,500,000,000 IDAG (SPEC RWD-1 and RWD-5).

### Fee Market

Transaction fees are paid to the `coinbase` of the block that applies the transaction (design item D2):
- The base-fee part (base fee per gas times gas limit, capped at the fee) is burned.
- The rest is split 50/50 between burning and the block's coinbase.
- A transaction a block skips (it does not apply to the state) pays no fee.

---

## Pool Mining

### Solo vs Pool Mining

| Aspect | Solo Mining | Pool Mining |
|--------|-------------|-------------|
| Rewards | Irregular, full block reward | Regular, proportional shares |
| Variance | High | Low |
| Minimum Hardware | High | Low |
| Fees | None | 1-3% |
| Current Status | Supported | Planned |

### Planned Pool Features

Future releases will support:
- Stratum protocol compatibility
- PPLNS (Pay Per Last N Shares) payout scheme
- Variable difficulty shares
- Real-time statistics API

---

## Optimization Tips

### CPU Optimization

1. **Disable hyper-threading** for mining-dedicated machines
2. **Use performance governor**: `cpufreq-set -g performance`
3. **Isolate mining cores**: Use `taskset` to dedicate cores
4. **Enable huge pages**: Improves memory access

```bash
# Enable huge pages
sudo sysctl -w vm.nr_hugepages=128

# Set CPU governor
sudo cpufreq-set -g performance

# Isolate cores 0-7 for mining
sudo taskset -c 0-7 ./node
```

### Memory Optimization

1. **Close unnecessary applications**
2. **Disable swap** for mining-only machines
3. **Use fast RAM** (DDR4-3200+ or DDR5)

### Network Optimization

1. **Use wired connection** instead of WiFi
2. **Enable port forwarding** for P2P (port 8080 default)
3. **Use low-latency DNS**

### Storage Optimization

1. **Use NVMe SSD** for data directory
2. **Separate data directory** from OS drive

---

## Troubleshooting

### High CPU Usage

**Problem**: Node using 100% CPU

**Solutions**:
1. Enable single-stream mode:
   ```bash
   ./node --single-stream
   ```

2. Limit CPU cores:
   ```bash
   taskset -c 0-3 ./node
   ```

### No Blocks Mined

**Problem**: Mining for hours with no rewards

**Check**:
1. Verify miner address is set:
   ```bash
   curl -X POST http://localhost:8546 \
     -d '{"jsonrpc":"2.0","method":"eth_getBalance","params":["0xYourAddress","latest"],"id":1}'
   ```

2. Check difficulty vs your hash rate:
   ```bash
   curl -X POST http://localhost:8546 \
     -d '{"jsonrpc":"2.0","method":"irondag_getDagStats","params":[],"id":1}'
   ```

3. Ensure node is synced:
   ```bash
   curl -X POST http://localhost:8546 \
     -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
   ```

### Memory Errors

**Problem**: Out of memory crashes

**Solutions**:
1. Reduce the database cache:
   ```toml
   db_cache_mb = 128
   ```

2. Enable more aggressive pruning:
   ```toml
   prune_interval_secs = 30
   keep_red_blocks = false
   ```

3. Add more RAM or enable swap

### Network Connection Issues

**Problem**: Low peer count

**Solutions**:
1. Add bootstrap peers:
   ```bash
   ./node --bootstrap-peer 192.168.1.100:8080
   ```

2. Enable port forwarding on router
3. Check firewall rules:
   ```bash
   sudo ufw allow 8080/tcp
   ```

---

## Security Considerations

1. **Secure your private keys** - Never share miner private keys
2. **Use firewall rules** - Only expose necessary ports
3. **Keep software updated** - Apply security patches promptly
4. **Monitor for anomalies** - Watch for unexpected hash rate drops
5. **Backup wallet** - Store miner address private key securely

---

## FAQ

**Q: Can I mine on a laptop?**
A: Yes, but use single-stream mode (`--single-stream`) to prevent overheating.

**Q: How do I know if I'm mining successfully?**
A: Check `irondag_getMiningDashboard` RPC method for block counts and rewards.

**Q: Can I mine to an exchange address?**
A: Yes, but ensure the exchange supports IDAG deposits.

**Q: What's the minimum payout?**
A: There is no minimum - rewards are credited directly to your miner address.

**Q: Can I run multiple miners on one machine?**
A: Yes, but use different data directories and ports for each instance.

**Q: Is GPU mining available?**
A: CPU mining is available now. GPU mining is planned for a future release.

**Q: How do I calculate profitability?**
A: Use the formula:
```
Daily Profit = (Your Hash Rate / Network Hash Rate) × Daily Emission × Price - Electricity Cost
```
