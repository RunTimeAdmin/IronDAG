# QUIC P2P and block sync: operations

**Purpose:** Explain how peering relates to sync, QUIC settings, and what to check when `net_peerCount > 0` but a node does not catch up.

## Transport

- **P2P uses QUIC over UDP** on the port passed to `--port` (not TCP).
- **Gossip** uses bidirectional streams with leading byte `0x01` (`STREAM_TYPE_GOSSIP`).
- **Sync** uses separate bidirectional streams with leading byte `0x02` (`STREAM_TYPE_SYNC`), on any QUIC connection, inbound or outbound.
- **Node authentication** (design item D5-2): the first stream of every connection has leading byte `0x04` (`STREAM_TYPE_AUTH`). Both nodes prove their ML-DSA-87 node key over a secret of this TLS session before anything else is accepted. The node ID is logged at startup (`Node ID: ...`) and for each peer (`Peer ... authenticated as node ...`). The key is `node_pq_key` in the data directory: back it up with the node, since a new key is a new node ID ([how to change it](NODE_KEY.md)). A seed saved before era 4 held an ML-DSA-65 key; read as ML-DSA-87 it gives the node a new ID, so pinned peers need the new one.
- The ALPN is `irondag/6` (era 4: ML-DSA-87 node keys and block headers; `irondag/5` was D5-5, no per-message Ed25519 signatures; sync protocol version 3). Older nodes fail the TLS handshake with newer ones. P2P TLS 1.3 accepts only the ML-KEM-1024 key exchange and the TLS_AES_256_GCM_SHA384 cipher suite (era 4; D5-3 used the X25519MLKEM768 hybrid): a peer that offers anything else fails the handshake, and there is no plaintext fallback.

Files of interest: `src/quic_transport.rs`, `src/network/connection.rs` (`handle_connection_streams`), `src/network/process.rs` (`handle_sync_stream`), `src/network/sync.rs` (`SyncClient::full_sync_quic`), `src/node/mod.rs` (`Node::sync_with_peers`).

## QUIC configuration (CLI)

| Flag | Default | Role |
|------|---------|------|
| `--port` | 8080 | **UDP** listen/connect address for QUIC |
| `--quic-idle-timeout <SECS>` | 30 | Max idle time before Quinn closes the connection (allowed range in CLI: 5–300) |

Internal tuning (see `quic_transport::create_endpoint`):

- **Idle timeout:** `quic_idle_timeout_secs` (from `--quic-idle-timeout`).
- **Keep-alive:** 10s interval to reduce idle disconnects during long operations.

If sync stalls on large chains, try `--quic-idle-timeout 120` on both ends.

## How sync works

A node's state is the canonical order of its best tip (design item D3b). Sync fetches blocks by **locator**, never by block number: parallel blocks can share a number, so numbers do not order a DAG.

1. **Which peers.** `Node::sync_with_peers` checks every connected peer, inbound and discovered ones included, every 16 s, and a peer as soon as it is dialled or sends a block whose parents this node lacks. One round runs at a time and syncs its peers one after another, so two peers never send the same pages at once. Peers asked for during a round wait for the next one.
2. **Tip check (`GetTip`).** The peer replies with its applied tip and that tip's cumulative work. If this node already holds the tip, or the peer claims no more work than this node's tip, nothing is downloaded.
3. **Locator (`GetBlocksAfter`).** Otherwise the node sends a locator: hashes along its own selected chain, the ten newest, then every 2nd, 4th, 8th... back to genesis. The peer finds the newest locator hash on its own selected chain, the newest block both chains share, and returns its applied order after it, at most 500 blocks per reply (and under 5 MiB). A peer that sends capability bit 12 is asked for a reply that carries each public key once (`GetBlocksAfterKeysOnce`). The node pages through with an offset until the peer has nothing more.
4. **Adding blocks.** Each block goes through `add_block_for_sync`, with full validation. If the peer's branch has more work, the node switches to it by undoing back to the fork and applying the branch, up to 200 blocks deep (`MAX_REORG_UNDO`). Mining pauses while a sync keeps making this node's chain heavier (see below).

Both requests use sync protocol version 3. The replies carry no signature of their own, because the connection already proved the peer's node key (D5-2). A peer's claimed work is not trusted: an overstated claim costs one request and adds nothing that fails validation.

## Firewall and hosting

- Open **UDP** for `--port`. P2P does not use TCP.
- The node listens and dials on IPv4 only, so give `--peer` and `--advertise` IPv4 addresses.

## When peering works but sync does not

### 1. "Peer's tip has no more work than ours"

Sync downloads only from a peer whose tip claims more work. Two nodes that each hold a different tip with equal work do not sync from each other until one of them extends its branch. That ends with the next block. To see which tips were compared, run both nodes with `RUST_LOG=irondag::network=debug`.

### 2. Sync stopped: block refused

A sync stops at the first block that fails validation, or that would switch branches more than 200 blocks deep (`Branch switch refused` in the logs). A deeper fork is not switched to: the node keeps its branch. The other node is not penalised for such a block.

### 3. No connection yet

A sync with a peer that has no QUIC connection yet is skipped; the next round, 16 s later, tries again. Dialled peers whose connection dropped are redialled by the same task.

### 4. Clock skew

A node refuses the handshake of a peer whose clock is more than **5 minutes** off in either direction (`Message timestamp out of acceptable range`), and it ignores a peer's gossip outside the same window. Sync replies carry no time of their own. A block stamped more than 15 seconds past the node's own clock is refused until the clock catches up, with no penalty for the peer that sent it. Keep NTP enabled on all nodes.

### 5. Inbound sync handler

The serving node answers on incoming QUIC streams in `handle_sync_stream`, which reads `MSHWSYNC`, the version and the request type. `Invalid magic`, `Unsupported sync version` or `Sync stream handling failed` on the **serving** node point at a version mismatch or corrupted framing.

## What to look for in logs

**Syncing node:**

- `Starting sync` with the peer's address.
- `Peer's tip has more work: syncing`, then `Sync finished` with the number of blocks added.
- `Peer's tip has no more work than ours` or `Already hold the peer's tip`: nothing to do. These two are logged at debug level, so start the node with `RUST_LOG=irondag::network=debug` to see them.
- `Sync stopped: block refused` with the block and the reason.
- `The best tip moved to another branch: undoing blocks after the fork` when a sync switches branches.

**Serving node:**

- `Sending N blocks after the fork point (offset M, B bytes) to ...`

## Mining during sync

Mining pauses for two minutes each time a sync has added 24 blocks that each gave the node a heavier tip, and resumes when the sync ends. A node that is far behind so does not mine on a tip it is about to leave, and a peer's claim of more work alone does not stop it.

## Recovering a node

The node does not wipe its chain on its own: peers' claims never discard local blocks. If a node's data directory is damaged, or was written before the D3b-3 relaunch (the node refuses to start on it), stop the node, move the data directory aside and start it again; it syncs from its peers. Copy `node_pq_key` into the new directory first. Without it the node gets a new node ID, and peers that pinned the old one refuse it.

With the systemd unit in `deploy/irondag-node.service`:

```bash
sudo systemctl stop irondag-node
cd /var/lib/irondag
sudo mv data data.old
sudo install -d -m 0700 -o irondag -g irondag data
sudo cp -p data.old/node_pq_key data/
sudo systemctl start irondag-node
```
