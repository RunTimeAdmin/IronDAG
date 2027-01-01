# Adversarial testnet program

The public testnet is there to be attacked. If you can make it stall, split, accept a bad block, reorganise deeply or lose coins, we want to know, and we will credit you for it. Run a node, try the attacks below and tell us what happened.

This is roadmap item 4.3. It runs on the era-4 testnet described in the [testnet policy](POLICY.md). The goal is at least 3 outside participants during a 90-day run without a reset.

## What you get

Public credit, no money. Participants are listed in [PARTICIPANTS.md](PARTICIPANTS.md) under the name or handle you choose, and confirmed findings are listed with your name in their post-mortem. A paid bug bounty is a separate, later item (roadmap 4.4, see [SECURITY.md](../../SECURITY.md)).

Testnet coins have no value. There is no faucet: you get coins by mining on your own node.

## Join

1. Download the newest `v0.` [release](https://github.com/RunTimeAdmin/IronDAG/releases), or build its tag from this repository (see the [README](../../README.md)) or with the repository's `Dockerfile`. The commit the always-on nodes run is in `deploy/public-testnet/compose-node-a.yml`. [Updating a node](../NODE_UPDATE.md) says which release each fork needs.
2. Start it on the testnet:

   ```
   irondagd --data-dir data --port 30480 \
     --genesis-hash 0x71279f33ab3a423b3e5bc71dcf943219d148098c0a0cb3678af724e742993069 \
     --peer <address from the status page> \
     --miner-address <your wallet address> \
     --advertise <your public IP>:30480
   ```

   The always-on nodes' P2P addresses are on https://explorer.irondag.io/status. If the page has none, do step 3 first: [open the issue](https://github.com/RunTimeAdmin/IronDAG/issues/new?title=Testnet%20participant) without an ID, ask for an address, and add the ID once your node runs. P2P is QUIC on UDP, so open that UDP port if you want others to dial you. Leave out `--advertise` if you can't.
3. The node logs its ID at startup (`Node ID: ...`). Open a GitHub issue titled "Testnet participant: <name>" with that ID and the name you want listed. Your node can mine, sync only (`--no-mining`) or attack.

You count as an outside participant once your node has kept a connection to an always-on node for 7 days, or once you report a confirmed finding. Maintainers and machines they run don't count.

## Targets

These are the behaviours we most want tested. Each one has a counter, on the [status page](https://explorer.irondag.io/status) (from the public `irondag_getNetworkHealth` RPC method) or on a node's `/metrics`, so the effect of an attack shows up there too.

| Target | What to try | What should happen |
|--------|-------------|--------------------|
| **Orphan floods** | Send many blocks whose parents nobody has, or blocks with parents you withhold. | The orphan pool stays bounded, old orphans are dropped, and honest blocks keep flowing. Counter: orphans received, orphan pool size. |
| **Bad Stream B blocks** | Send Stream B blocks with invalid Argon2d proof of work, so nodes spend 30 ms or more checking each one. | Cheap checks run first, a peer sending bad proof of work is banned, and verification can't fill every CPU. Counter: blocks rejected, by reason. |
| **Bad blocks of any kind** | Wrong signatures, wrong parents, timestamps far off, oversized blocks, wrong header commitments. | Rejected, the sender penalised. Counter: blocks rejected, by reason. |
| **Reorg attempts** | Mine a branch in private and release it, or mine in parallel to push honest blocks out of the blue set. | Fork choice follows blue work. A short private branch reorganises a little or not at all; red blocks mint nothing. Counter: reorgs and their depth, red blocks. |
| **Peer resource exhaustion** | Many connections, many streams, slow readers, oversized or malformed messages. | QUIC limits cap each connection, a slow peer can't stall the node, and misbehaving peers are banned. Counter: peers connected, peers banned. |
| **Transaction spam** | Floods of valid but cheap transactions, invalid signatures, replays, nonce gaps. | The mempool stays bounded and fees decide what's included. Counter: mempool size. |

Anything else that breaks a property in the [threat model](../POST_QUANTUM_THREAT_MODEL.md) or the [testnet policy](POLICY.md) counts too.

## Rules

- **Attack the chain and the P2P protocol, not the servers.** The P2P port is in scope, and so is the explorer's public read-only RPC at `https://explorer.irondag.io/rpc`. SSH, other services on the hosts, the hosting providers' networks and the irondag.io website are out of scope.
- **No volumetric network floods.** Saturating a link proves nothing about IronDAG and hurts other people on the same network. Protocol-level floods (many messages, many streams) are in scope.
- **Stop once the point is made.** If an attack stalls the chain, stop it and report it. Don't keep it running for days.
- **Keep it on the testnet.** Don't use findings against any other network before they're fixed.

## Report

- **Anything that would matter on a real network** (a remote crash, a consensus split, accepting an invalid block or signature, stealing coins, exposing a key): report it privately first, through GitHub private vulnerability reporting, as [SECURITY.md](../../SECURITY.md) describes. It's published once fixed.
- **Anything else** (the testnet slowed down, a counter misbehaved, a limit was too generous): open a GitHub issue with what you did, when (UTC), your node ID and what you saw.

Every confirmed finding gets a post-mortem in [incidents/](incidents/README.md) with your name, unless you ask to stay anonymous.
