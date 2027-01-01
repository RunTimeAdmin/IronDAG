# IronDAG Mining Guide

An IronDAG node mines by itself: there is no separate mining program. This guide covers the two proof-of-work streams, the options that matter to a miner, and how to check that your node earns rewards.

Install or build the node first ([Getting Started](../wiki/Getting-Started.md)). To mine on the public testnet, also use the genesis hash and peer address from the [testnet instructions](testnet/ADVERSARIAL.md#join). Testnet coins have no value.

The commands below use `irondagd`. If you built it yourself, it is `irondag-blockchain/target/release/irondagd`.

---

## Quick start

```bash
irondagd --miner-address <your wallet address>
```

Mining is on by default and uses both streams. Without `--miner-address`, rewards go to a placeholder address that no one controls, and the node warns about it at startup.

The address is 40 hex characters, with or without `0x`. Use one from the [desktop wallet](../USER_GUIDES/WALLET_GUIDE.md): the chain accepts only post-quantum signatures, so coins mined to a MetaMask or other ECDSA address can never be spent.

---

## The two streams

| | Stream A | Stream B |
|---|---|---|
| Algorithm | Blake3 | Argon2d (RFC 9106), 64 MiB, 1 pass, 1 lane |
| Target block time | 10 seconds | 5 seconds |
| Block reward | 50 IDAG | 25 IDAG |
| Suited to | ASICs and fast CPUs | CPUs |
| Most transactions in a block | 10,000 | 5,000 |

Both streams add blocks to the same chain.

A Stream B hash fills a 64 MiB matrix and reads it in an order that depends on the data, so a miner needs about 64 MiB for every hash it runs at once. That raises the cost of dedicated hardware without ruling it out, and Argon2d can be mined on a GPU. The node itself mines on the CPU only. See [Stream B](STREAM_B_ARGON2D.md) for the parameters and the reasoning.

Older versions had a Stream C without proof of work. It is gone: the node ignores `--enable-stream-c`, and refuses Stream C blocks.

### Difficulty

Each block's difficulty is set by consensus, from the stream's recent blocks in its ancestry (a linearly weighted moving average over 60 solve times). One solve time counts as at most 6 target times, and difficulty never drops below the stream's starting value. From block 525,000 on, it also falls when a stream has had no block for about 5 minutes. Peers recompute the value and refuse a block that declares another, so a miner can't choose it.

---

## Options

| Option | What it does |
|--------|--------------|
| `--miner-address <address>` | Where rewards go |
| `--single-stream` | Mine Stream A only |
| `--stream-b-workers <N>` | How many Stream B hashes run at once, 1 to 16. Each holds 64 MiB for as long as the node runs. The default is one per CPU, at most 16 |
| `--disable-mining` | Run the node without mining |

`--mining-backend` accepts `cpu` and `auto`, which are the same. The node stops if you give it `gpu`.

The first two and the last can also go in the file you pass with `--config`. Keys sit at the top level, without sections:

```toml
miner_address = "<your wallet address>"
single_stream = false
disable_mining = false
```

The node logs `[config] ignoring` for a key or section it doesn't know, so look for that after a change.

### Hardware

Plan for 64 MiB per Stream B worker on top of the [system requirements](../wiki/Getting-Started.md#system-requirements) of a node. Stream A uses about a quarter of the CPUs. A node that mines also checks Stream B blocks from peers with the same workers, so fewer workers means slower checks too.

On a small machine or a laptop, start with `--single-stream`, or keep both streams and set `--stream-b-workers 1`.

---

## Check that it works

The log has a line for every block the node mines:

```
Stream A: Mined block #1 (0 txs) - reward if blue: 50 IDAG
```

"If blue" matters. Blocks found at nearly the same time both stay in the DAG, but consensus marks one that arrives too late as red, and a red block pays nothing.

Your balance is the exact figure. This call needs no API key:

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["<your wallet address>","latest"]}' \
  http://127.0.0.1:8546
```

The reply is in base units, as hex (1 IDAG = 10^18).

Two more methods need the API key that the node prints at startup:

```bash
curl -s -H 'Content-Type: application/json' -H 'X-API-Key: <key>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"irondag_getMiningStatus","params":[]}' \
  http://127.0.0.1:8546
```

`irondag_getMiningStatus` says whether the node is mining (`is_mining`) and how many transactions are waiting (`pending_txs`). `irondag_getMiningDashboard` looks at the last 100 blocks. For each stream it gives the blocks in that sample (`blocks_in_sample`), how many of them paid your miner address (`blocks_mined`), and their block rewards (`earnings`). It counts red blocks as if they paid, and leaves out fees.

---

## Rewards

| Stream | Blocks a day | Reward | IDAG a day, at most |
|--------|--------------|--------|---------------------|
| A | 8,640 | 50 IDAG | 432,000 |
| B | 17,280 | 25 IDAG | 432,000 |

These are for the whole network, at the target block times and with no red blocks. Miners share them in proportion to their hashrate on each stream, so your blocks per day depend on everyone else's hardware as well as your own.

### Halving

Block rewards halve every 12,614,400 block numbers. The testnet adds a number about every 4 seconds, so that is about every 1.6 years:

| Years | Stream A | Stream B | IDAG a day, at most |
|-------|----------|----------|---------------------|
| 0 to 1.6 | 50 IDAG | 25 IDAG | 864,000 |
| 1.6 to 3.2 | 25 IDAG | 12.5 IDAG | 432,000 |
| 3.2 to 4.8 | 12.5 IDAG | 6.25 IDAG | 216,000 |

From Fork 7 on, which has no start height yet, they halve every 31,536,000 numbers, about every 4 years, and stop at the supply cap of 2,500,000,000 IDAG ([SPEC](../SPEC.md) RWD-1 and RWD-5).

### Fees

The block that applies a transaction earns part of its fee. The sender is charged the gas used times the effective gas price. The base-fee part of that (base fee per gas times gas used) is burned, and the rest is split evenly between burning and the block's miner. A transaction that a block skips pays no fee.

### Pools

There is no pool mining. Every node mines for its own address.

---

## Mining during a sync

Mining pauses when a sync has added 24 blocks that each gave the node a heavier chain tip. It resumes when the sync ends, or two minutes after the last 24 such blocks. That way a node that is far behind doesn't mine on a tip it is about to leave. The log says so:

```
Mining paused during initial block download
Mining resumed after sync complete
```

---

## Troubleshooting

### No blocks mined

1. Look for `Mined block` in the log. If the lines are there, the node mines, and the balance to check is the one of the `Miner Address` printed at startup.
2. Call `irondag_getMiningStatus`. If `is_mining` is false, the node was started with `--disable-mining` or stopped with `irondag_stopMining`.
3. Compare your block number (`eth_blockNumber`) with the [explorer](https://explorer.irondag.io). A node that is still catching up pauses mining.
4. Your hashrate may be small next to the network's. Blocks then come rarely, and at random.

### The CPU is always busy

That is mining. Use `--stream-b-workers` with a lower number, `--single-stream` or `--disable-mining`.

### Out of memory

Each Stream B worker holds 64 MiB, so lower `--stream-b-workers` first. The database cache is 256 MB by default, and `--db-cache-mb` changes it.

### No peers

P2P is QUIC over **UDP**, on port 8080 unless you set `--port`. A node can dial out without an open port. Open it if others should be able to dial you:

```bash
sudo ufw allow 8080/udp
```

`--peer <IP:PORT>` adds a peer to dial. For more, see [QUIC P2P and block sync](QUIC_SYNC_OPERATIONS.md).

### Several nodes on one machine

Give each its own `--data-dir`, `--port` and `--rpc-port`. They share the CPU, so together they don't mine more than one node would.

---

## Keep your keys safe

The node needs only your address. Keep the wallet's key in the wallet, back it up, and never paste it into a node, a config file or a support request.
