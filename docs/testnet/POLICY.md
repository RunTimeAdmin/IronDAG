# Public testnet policy

This is what the public IronDAG testnet promises, and what happens when it breaks a promise.

## The chain

| | |
|---|---|
| Era | 4 |
| Chain ID | 11569 |
| Genesis hash | `0x71279f33ab3a423b3e5bc71dcf943219d148098c0a0cb3678af724e742993069` |
| Genesis started | 2026-12-12 06:05 UTC |
| Forks with a height | Fork 5 at block 525,000, Fork 6 at block 1,000,000 |
| Always-on nodes | 2 (node A and node B), run by the maintainer |
| Explorer and status | https://explorer.irondag.io, status at https://explorer.irondag.io/status |

Start a node with `--genesis-hash 0x71279f33ab3a423b3e5bc71dcf943219d148098c0a0cb3678af724e742993069`. A node whose genesis differs refuses to start, so you can't join the wrong chain by accident.

## No planned resets

From the era-4 genesis on 2026-12-12, the testnet will not be reset on purpose. The chain, its balances and its history carry forward.

- **Consensus changes ship as forks activated at a block height** announced in advance, not as a new genesis. A node that hasn't upgraded by then stops following the chain until it does ([how to update](../NODE_UPDATE.md)).
- **Node upgrades that don't change consensus** roll out one node at a time with the data kept. Each one is recorded in a pull request that updates `deploy/public-testnet/`.
- **A reset is still possible** if the chain can't be recovered any other way: a bug that corrupts state on every node, or a consensus failure that a height-activated fork can't repair. It counts as a failure of this policy and gets a post-mortem.

The goal (roadmap 4.3) is 90 days without a reset, so 2027-03-12 at the earliest. A reset starts the count again.

## Post-mortems

Every one of these gets a written post-mortem in [`incidents/`](incidents/README.md):

- a reset of the chain, for any reason;
- the chain not adding blocks for 30 minutes or more;
- both always-on nodes being down at once for 30 minutes or more;
- a successful attack from the [adversarial program](ADVERSARIAL.md) list, once it's fixed.

A post-mortem says what happened, when, what users saw, the cause, the fix and what changes so it doesn't happen again. It is published within 7 days, in a pull request anyone can comment on. Times are UTC. Server host names and addresses stay out of it: the nodes are "node A" and "node B".

## Status

https://explorer.irondag.io/status shows, as node A (the explorer's node) sees it: whether its genesis matches the pin, days without a reset, the height, the newest block's age, peers connected and banned, the red share of the DAG, and the counters from the [adversarial program](ADVERSARIAL.md) (refused blocks by reason, orphans, reorgs). The counters come from the public `irondag_getNetworkHealth` RPC method and start at zero when the node starts. The page also lists the always-on nodes' P2P addresses for `--peer`. Node operators get the same counters on `/metrics` and in the Grafana dashboard `grafana/dashboards/irondag-adversarial.json`.

The node raises its own alarm when the chain stalls: an ERROR log line and `GET /health` answering 503 after 10 minutes without a block. Node A also pings an outside dead-man check every 5 minutes (`deploy/public-testnet/stall-ping.sh`).

## What this testnet is not

Testnet coins have no value and never will. The chain may still have bugs that lose funds or history, which is what the adversarial program is for. There is no mainnet.
