# Testnet load tests

Dated results from `irondag-blockchain/src/bin/load_test.rs` against the public testnet. Each run's figures come from the tool's own `--report` output and from the nodes' logs and `irondag_getDagStats`.

## Setup

- **Network:** the public era-4 testnet (chain ID 11569). Two mining nodes, node A and node B, both run by the maintainer, on small cloud servers, each node container capped at 2 GiB of memory (4 GiB from run 4 on). This is not a global validator set: two nodes under one operator, with low latency between them.
- **Entry point:** a third node that does not mine, synced to the same chain. Every transfer was sent to it, and it relayed them to A and B.
- **Transfers:** ML-DSA-87 (the default scheme), 27,000 gas each, about 7.4 KB on the wire, from 4,096 sender accounts funded at the start of the run.
- **Rates:** 25, 50, 100 and 150 transfers a second offered, 60 s each, then up to 180 s for the rest to be mined.
- **How a transfer counts as mined:** the tool polls each sender's nonce every 2 s. A transfer counts once the chain the entry node follows has applied it, so a transfer included in two parallel blocks counts once, and one in a block the chain later drops does not count.
- **One transfer in flight per sender.** The RPC accepts only a sender's next nonce, so a sender waits for its last transfer to be mined before sending again. With 4,096 senders and a median of 95 s from send to mined, the tool cannot offer more than about 43 a second for long. "No free sender" in the tables counts the sends skipped for that reason.

## Results

### Run 4: testnet25, 2026-12-13 22:07 UTC (main 1da2fa8)

The first run since the node stopped holding old blocks' signatures in memory (#224).

| Target TPS | Offered | Accepted | Refused | No free sender | Mined in phase | Mined TPS |
|---|---|---|---|---|---|---|
| 25 | 1484 | 1484 | 0 | 0 | 1106 | 18.0 |
| 50 | 2783 | 2783 | 0 | 0 | 1458 | 21.1 |
| 100 | 3017 | 2517 | 500 | 2979 | 1050 | 17.5 |
| 150 | 2379 | 2379 | 0 | 6616 | 1953 | 26.2 |

- **All 9,163 accepted transfers were mined;** none was left in flight. The chain's transaction count rose by 13,285: this run's 4,096 funding transfers and 9,163 transfers, plus 26 funding transfers from a first try that stopped (below).
- **Peak:** 3,203 mined in 30 s, 107 a second.
- **Average:** 33 a second over the 275 s from the first send to the last transfer mined.
- **Latency:** send to mined, median 66 s, 90th percentile 116 s, max 139 s.
- **Refused:** 500 sends, 491 of them "Invalid nonce: expected 0, got 1" and 9 "expected 1, got 2", the same moved-back tip as in run 3. The senders were retired; their earlier transfers were not lost.
- **First try:** stopped in funding round 4 with "Insufficient balance: have 0". The entry node's best tip moved to another branch one second before, undoing the payment that funded the sender for a moment. The tool retries a funding transfer refused for its nonce (#219) but not one refused for its balance. The run was started again with fresh senders.
- **Nodes:** no restarts, bans, errors or oversized blocks. A trimmed 68 block templates to fit the size limit, B 4. Memory went from 817 MiB to 938 MiB on A and from 1.07 to 1.40 GiB on B, against about 1.8 GiB on both after run 3 on a shorter chain. In the idle hour before the run A stayed at about 812 MiB while B rose from 840 to 953 MiB; B's extra use is not explained yet.

### Run 3: testnet24, 2026-12-13 17:30 UTC (main ac26e3b)

| Target TPS | Offered | Accepted | Refused | No free sender | Mined in phase | Mined TPS |
|---|---|---|---|---|---|---|
| 25 | 1495 | 1495 | 0 | 0 | 1224 | 17.7 |
| 50 | 2364 | 2364 | 0 | 0 | 1523 | 20.8 |
| 100 | 3116 | 3016 | 100 | 255 | 363 | 4.3 |
| 150 | 1572 | 1572 | 0 | 7406 | 1518 | 25.1 |

- **All 8,447 accepted transfers were mined;** none was left in flight. The chain's transaction count rose by 12,543: the 4,096 funding transfers plus the 8,447.
- **Peak:** 3,155 mined in 30 s, 105 a second.
- **Average:** 28 a second over the 297 s from the first send to the last transfer mined.
- **Latency:** send to mined, median 95.5 s, 90th percentile 130.5 s, max 147 s.
- **Refused:** 100 sends, all "Invalid nonce: expected 0, got 1". The entry node's best tip briefly moved back past the block that held those senders' first transfers. The first transfers were not lost; the senders were retired.
- **Nodes:** no restarts, bans, errors or oversized blocks. A trimmed 14 block templates to fit the size limit. Memory rose from about 1.3 to 1.8 GiB of the 2 GiB cap on both A and B, and stayed there after the run. An hour later both were near 1.9 GiB and still growing, so at 18:35 UTC the cap was raised to 4 GiB and glibc limited to two malloc arenas (`MALLOC_ARENA_MAX=2`); after the restart each used about 1.4 GiB. The node keeps every block in memory, so its use grows with the chain.
- The 100 TPS phase looks slow because the transfers it sent were mined late, in the next phase and the drain; the chain height rose at the same pace throughout.

### Run 2: testnet23, 2026-12-13 15:10 UTC (main 7349bf6)

9,175 of 9,695 accepted transfers mined; 520 never were. Peak 103 a second over 30 s, median latency 61 s. The 520 were transfers that arrived at a miner before the block holding their sender's previous transfer. They waited in the miner's queue for transfers with a future nonce, and nothing moved them to the pool when that block came from the other node, so they expired after 5 minutes. Fixed in #220, which run 3 confirms.

### Run 1: testnet22, 2026-12-13 (main 27c7a10)

1,885 of 5,981 accepted transfers mined, then mining stopped. Once more than a block's worth of transfers was waiting, node A built blocks that came out over the 4 MiB limit after the miner's header signature was added, and discarded every one. Fixed in #215: the miner now sizes a block with room for its signature.

## The ceiling

A block holds at most 4 MiB. The two streams target one block every 10 s (Stream A) and every 5 s (Stream B), 0.3 blocks a second together. An ML-DSA-87 transfer is about 7.4 KB, so about 560 fit a block: about 170 transfers a second at most. About 7.2 KB of each transfer is the signature and public key.

The measured peak, 107 a second over 30 s, is below that ceiling. The runs above were limited by the sender count and the time to mining, not by full blocks. On these two nodes the chain also advanced at about 0.21 heights a second, not the 0.3 target.

## Not measured yet

- Sustained throughput with enough senders to keep blocks full.
- How many transfers are included twice in parallel blocks under load. Run 2 suggested about 12% of block slots, counted from the explorer's per-height view; it was not checked on run 3.
- Behaviour with outside nodes, longer distances or more than two miners.

## Reproduce

```bash
load_test --rpc-url http://127.0.0.1:<rpc-port> --seed-file <funder.seed> --api-key-file <api.key> \
  --senders 4096 --rates 25,50,100,150 --phase-secs 60 --drain-secs 180 --report load.md
```

The funding account needs about 2 IDAG for 4,096 senders at these settings. See the tool's header comment for every flag.
