# Testnet load tests

Dated results from `irondag-blockchain/src/bin/load_test.rs` against the public testnet. Each run's figures come from the tool's own `--report` output and from the nodes' logs and `irondag_getDagStats`.

## Setup

- **Network:** the public era-4 testnet (chain ID 11569). Two mining nodes, node A and node B, both run by the maintainer, on small cloud servers, each node container capped at 1 CPU and 2 GiB of memory (4 GiB from run 4 on, 2 CPUs from run 7 on). This is not a global validator set: two nodes under one operator, with low latency between them.
- **Node B's server was held to 30% of its CPU in every run so far.** Its hosting provider limits a server after hours of high use. The provider's figures, read on 2026-12-16, show this one limited from about 23:00 UTC on 2026-12-12 until the limit was lifted by hand on 2026-12-16. That left about 1.2 of its 4 CPUs for node B and everything else on the server, whatever the container's own cap said. Two stuck processes had pushed the server to about 70% for 11 hours before that. Node A's server was never limited. Runs 1 to 8 therefore understate what two healthy nodes can do, by an amount not measured.
- **Entry point:** a third node that does not mine, synced to the same chain. Every transfer was sent to it, and it relayed them to A and B (in run 8, to A only).
- **Transfers:** ML-DSA-87 (the default scheme), 27,000 gas each, about 7.4 KB on the wire, from 4,096 sender accounts funded at the start of the run (8,192 from run 5 on).
- **Rates:** 25, 50, 100 and 150 transfers a second offered, 60 s each, then up to 180 s for the rest to be mined. Runs 5 to 8 list their own.
- **How a transfer counts as mined:** the tool polls each sender's nonce every 2 s (6 s from run 5 on). A transfer counts once the chain the entry node follows has applied it, so a transfer included in two parallel blocks counts once, and one in a block the chain later drops does not count.
- **One transfer in flight per sender.** The RPC accepts only a sender's next nonce, so a sender waits for its last transfer to be mined before sending again. With 4,096 senders and a median of 95 s from send to mined, the tool cannot offer more than about 43 a second for long. "No free sender" in the tables counts the sends skipped for that reason.

## Results

### Run 8: testnet30, 2026-12-15 19:13 UTC (main d91ba43, tool from #245)

The first run with an optimised build of the tool, which offers 996 transfers a second to a fake node that accepts everything, against 79 for the debug build. Four steps of 300 s each, with no wait between them. The entry node was connected to node A only, because the link from its computer to node B was losing 19 to 28% of packets that day.

| Target TPS | Offered | Accepted | Refused | No free sender | Applied, about |
|---|---|---|---|---|---|
| 50 | 14999 | 14999 | 0 | 0 | 44 a second |
| 100 | 28022 | 26291 | 1731 | 1776 | 69 a second |
| 150 | 21634 | 21408 | 226 | 23361 | 63 a second |
| 200 | stopped after about 2 minutes | | | | |

The run was stopped by a memory guard at 19:38 UTC, when node B's memory reached 3.71 GiB of its 4 GiB cap. The tool writes its report at the end, so there is none: no latency, peak or refusal reasons for this run. The last column comes from node A's count of applied transactions, read at the nearest whole minutes, so it is approximate and includes transfers sent in the step before.

- **All 77,109 transfers sent were mined:** the entry node logged 77,109 sends to node A, and the count of applied transactions went from 205,693 to 282,802 on both A and B, a rise of 77,109. That is 8,192 funding transfers plus 68,917 of load. The three finished steps account for 62,698 of those; the rest came from the step that was cut short.
- **The chain kept up at 50 a second and fell behind at 100.** At 150, senders still waiting for their last transfer left more than half of the sends without a free sender.
- **Average:** 57 a second from the first load transfer to the last one mined, against 35 in run 7. From 19:27 to 19:41, with transfers always waiting, about 63.
- **Node A mined nearly all of it.** Its blocks carried 85,373 transactions and node B's 286. A node passes on a transfer it receives over RPC, but not one it receives from a peer, so B got almost none. 63 a second is therefore close to one miner's rate, not two.
- **About 10% of block space repeated a transfer.** The blocks of both nodes carried 85,659 transactions, 8,550 more than the chain applied. The copies may sit in parallel blocks or in blocks whose transactions were not applied; this was not traced.
- **Block fill:** during the load, 198 of A's 342 blocks held transactions and 107 were full. The largest held 563.
- **CPU:** A hit its 2 CPU cap in 79% of scheduler periods during the load, against 42% before it. B, with almost nothing to mine, went from 34% to 37%. The computer running the tool and the entry node averaged over 90% CPU, so it may have held the run back too.
- **Memory:** the nodes' own memory went from 2.34 to 3.30 GiB on A and from 2.57 to 3.77 GiB on B, and had not fallen an hour later. The cause is not known yet. The cap was raised to 6 GiB afterwards (#244).
- **Nodes:** no restarts, bans or errors. A trimmed 728 block templates to the size limit and dropped 7 gossip streams. B dropped one oversized message and paused mining for catch-up 33 times, A once.
- **Repeated sends:** 46 requests from the tool to the entry node, on the same computer, failed to connect and were sent again.
- **Funding:** 10.71 IDAG, 13 rounds, 442 s.
- **Two earlier tries failed during funding,** one on a node timeout while the entry node was sending to B, one on a single failed HTTP request. Every transfer they sent was mined. #245 makes the tool send again instead.

### Run 7: testnet30, 2026-12-15 13:33 UTC (main d91ba43)

Run 5's settings again. Since run 6, its change to `irondag_sendRawTransaction` was reverted (#238), a gossip send that waits too long for a busy stream no longer drops that stream (#241), each node went from 1 CPU to 2 (#240), and two stuck processes that were using about 2 CPUs on node B's host were stopped. The run does not show how much each one helped.

| Target TPS | Offered | Accepted | Refused | No free sender | Mined in phase | Mined TPS |
|---|---|---|---|---|---|---|
| 200 | 65390 | 65316 | 74 | 0 | 64617 | 35.5 |

- **All 65,316 accepted transfers were mined;** none was left in flight and none was included twice. The miners agree: the count of applied transactions went from 123,098 to 196,606 on both A and B, a rise of 73,508, which is the 8,192 funding transfers plus the 65,316.
- **The entry node kept its streams:** no write timed out and it dropped no gossip stream, against 26 timeouts in run 5 and 4,008 in run 6. 217 sends gave up waiting for a busy stream, all of them to node B and all within three separate minutes. No transfer was lost to them.
- **The tool still offered only 36 a second, not 200.** With 64 sends in flight, each one took about 1.8 s from start to finish, and the phase ran about 1,820 s instead of 600. Most of that was not the entry node sending to its peers, which took 0.32 s per transfer on average; for 71% of the phase no transfer was waiting on a peer at all.
- **The tool itself cannot offer 200.** It signs each transfer inside those 64 sends, it was an unoptimised debug build, and it shared a 4-core computer with the entry node. Pointed at a fake node that accepts everything at once, with the entry node stopped, the same build offered 79 a second at most. Runs 5 to 7 were all held back by this.
- **Slow spells at the entry node:** 8,249 of the 65,316 requests took more than 1 s there, 705 of them more than 5 s, the longest 10.4 s. Some of that was waiting on a busy stream; the rest is not explained yet.
- **Average:** 35 a second over 1,845 s, against 30 in runs 5 and 6.
- **Peak:** 2,341 mined in 30 s, 78 a second. Run 5 had 132.
- **Latency:** send to mined, median 15.4 s, 90th percentile 30.3 s, max 90.6 s. Run 5's median was 155 s.
- **Block fill:** 545 blocks at 0.30 a second, averaging 120 transactions, 21% of the 564 that fit.
- **Both nodes mined transfers:** 340 of A's 366 blocks and 170 of B's 182 held transactions. B paused mining for catch-up 29 times, A 4.
- **Refused:** 74 sends, all failed HTTP requests from the tool to the entry node, which ran on the same computer.
- **CPU:** sampled every 30 s for the first time. The share of scheduler periods in which a node hit its 2 CPU cap went from 25% before the load to 63% during it on A, and from 35% to 56% on B. B's host also lost about 27% of its CPU time. This was first put down to other machines on the same hardware; it was the provider's CPU limit (see Setup).
- **Nodes:** no restarts, bans or errors. A trimmed 53 blocks to the size limit, B 23. B dropped 4 gossip streams. Memory was 2.5 GiB on A and 2.8 GiB on B after the run, of the 4 GiB cap.
- **Funding:** 8.76 IDAG, 13 rounds, 759 s.
- **First try:** stopped while the tool was still creating its accounts, because the computer it ran on was nearly out of memory. It had sent nothing. The tool needs about 1.6 GB for 8,192 senders.

### Run 6: testnet29, 2026-12-14 23:17 UTC (main 508746b)

Run 5's settings again, to measure #236: `irondag_sendRawTransaction` replied at once and relayed in the background, with up to 1,024 relays running. It did worse, and #238 reverted it.

| Target TPS | Offered | Accepted | Refused | No free sender | Mined in phase | Mined TPS |
|---|---|---|---|---|---|---|
| 200 | 26426 | 26426 | 0 | 29956 | 18234 | 26.9 |

- **2,188 accepted transfers were never mined.** The tool counted 18,234 mined and 8,192 in flight, then gave up after 60 s without progress. It asks the entry node, which had stopped at height 53675 while the miners went on. The miners' own count of applied transactions went from 98,860, once funding was done, to 123,098 on both A and B by 23:51: 24,238 of the 26,426. It did not move again in the next 38 minutes. Run 5 lost none.
- **Why:** with no wait for the relay, transfers queued up inside the entry node faster than it could send them to its two peers, and passed the 10 s write timeout. During the load 4,008 writes timed out, and each dropped that peer's gossip stream; 13,145 sends were then skipped because there was no stream. A skipped relay is not retried, and the entry node does not mine, so those transfers had no other way into a block.
- **Offered:** 39 a second over the 678 s phase, against 33 in run 5.
- **Average:** 30 a second over the 808 s from the first send to the last transfer mined, the same as run 5.
- **Peak:** 2,251 mined in 30 s, 75 a second, as the entry node saw it. Run 5 had 132.
- **Latency:** send to mined, median 33 s, 90th percentile 57.5 s, max 90.5 s, over the 18,234 the tool saw. The later ones took longer, so this does not compare with run 5's 155 s.
- **Block fill:** the entry node's DAG gained 170 blocks in 743 s, averaging 107 transactions, 19% of the 564 that fit, with no transfer included twice.
- **Mining pauses:** node A mined nothing from 23:46:45 to 23:49:18 while it caught up with B, and its connection to B dropped once in that time. B paused 36 times during the load. This time B's blocks did carry transfers: 34 of the 48 it mined, against none of its last 22 in run 5.
- **Nodes:** no restarts, bans or errors. A trimmed 63 blocks to the size limit, B 34. B dropped 9 oversized messages and A 2. Nine of those 11 came from the entry node, most likely frames cut off by its write timeouts. Memory was 3.0 GiB on A and 2.8 GiB on B after the run, of the 4 GiB cap.
- **Funding:** 8.76 IDAG, 13 rounds, 787 s.

### Run 5: testnet25, 2026-12-14 02:19 UTC (main d8959ba, plus `--poll-secs` and paced funding from #228)

An attempt to hold blocks full: 8,192 senders, 200 transfers a second offered for 600 s, nonces polled every 6 s to stay under the node's limit of 100,000 RPC requests a minute.

| Target TPS | Offered | Accepted | Refused | No free sender | Mined in phase | Mined TPS |
|---|---|---|---|---|---|---|
| 200 | 26924 | 26924 | 0 | 459 | 19459 | 23.8 |

- **All 26,924 accepted transfers were mined;** none was left in flight, none was refused, and no transfer was included twice: the entry node's DAG gained 26,924 transactions in 268 blocks over the load.
- **The tool offered only 33 a second, not 200.** With 64 sends in flight, each one took about 1.4 s on average (worked out from the rate, not measured). That includes signing in the tool, which run 7 showed to be a limit of its own, and the wait in `irondag_sendRawTransaction` until the entry node has relayed the transfer to its peers, up to 10 s when a relay write timed out (26 times; each dropped that gossip stream). The phase ran 817 s instead of 600 because of it, and "Mined TPS" is over those 817 s.
- **Peak:** 3,972 mined in 30 s, 132 a second, the highest so far.
- **Average:** 30 a second over the 899 s from the first send to the last transfer mined.
- **Latency:** send to mined, median 155 s, 90th percentile 226 s, max 254 s.
- **Block fill:** 268 blocks at 0.30 a second, averaging 100 transactions, 18% of the 564 that fit. Node A trimmed 45 Stream A templates to the size limit, and 8 of the last 100 Stream A blocks held 563, so blocks were full only in bursts.
- **Node B mined almost nothing:** in the last 100 blocks of each stream, all 22 of B's blocks were empty and A mined every block that held transactions. B paused mining for catch-up 159 times during the run, each time A's tip had more work than its own, and its log counts 50 blocks with transactions out of 152 mined. Throughput rested on node A alone. Why B's blocks stay empty is not explained yet.
- **Funding:** 8.76 IDAG, 13 rounds, 927 s. A first try stopped in funding with "Rate limit exceeded": waiting on a round of 4,096 payers read every payer's nonce once a second, over the node's limit, and a refused read ended the run. Its senders were funded from the same account and the money stays in their throwaway accounts. #228 paces those reads and retries refused ones.
- **Nodes:** no restarts, bans or errors. B dropped one oversized message and penalized one malformed message, both from an address outside the testnet. Memory went from 1,008 MiB to 1.64 GiB on A and from 1.42 to 1.93 GiB on B, of the 4 GiB cap.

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

The measured peak, 132 a second over 30 s in run 5, is below that ceiling. Runs 1 to 4 were limited by the sender count and the time to mining. Run 5 had senders to spare but was limited by the rate the tool could offer, and by node B, whose blocks carried almost none. Run 6 took away the wait for the relay, and the entry node's sends to its peers then timed out. Run 7 lost nothing and mined more on average. The tool, as built and run for runs 5 to 7, offers 79 transfers a second at most, so none of them shows what the network itself can sustain. Run 8 offered enough, and held about 63 a second with only node A mining transfers. Blocks were full only in bursts. The chain advanced at about 0.21 heights a second in runs 1 to 4, 0.22 in run 5 and 0.24 in run 7. In runs 5 and 7 the entry node's DAG gained 0.30 blocks a second, the two streams' combined target, counting parallel blocks at the same height.

## Not measured yet

- Any run with node B at full speed. Before a run, check that the provider is not limiting either server.
- Sustained throughput with both miners' blocks kept full. Runs 5 to 7 could not offer enough, and in run 8 only node A received the transfers. The next run needs nodes that pass on transfers from peers, and better a separate computer for the tool.
- Why node memory grows with the transfers mined, and whether it levels off.
- What makes the entry node's sends to a peer stall at times: its own upload, or peers that read slowly. In run 6, 86% of its timed-out writes were to node B, and in run 7 so was every send that gave up on a busy stream. Both nodes hit their CPU cap more often under load in run 7, which fits slow readers but does not prove it. Node B's server was also CPU-limited in both runs (see Setup), the most likely reason its side was slow.
- Transfers included twice in parallel blocks under load. Run 2 suggested about 12% of block slots, counted from the explorer's per-height view; run 5 counted none from the DAG totals, but with node B's blocks empty there was little chance of it. Run 7 also counted none, with both nodes' blocks carrying transfers, so this looked rarer than run 2 suggested. Run 8 had about 10% repeated space, nearly all of it in node A's own blocks, not traced yet.
- Behaviour with outside nodes, longer distances or more than two miners.

## Reproduce

```bash
load_test --rpc-url http://127.0.0.1:<rpc-port> --seed-file <funder.seed> --api-key-file <api.key> \
  --senders 4096 --rates 25,50,100,150 --phase-secs 60 --drain-secs 180 --report load.md
```

The funding account needs about 2 IDAG for 4,096 senders at these settings. Runs 5 to 7 used `--senders 8192 --rates 200 --phase-secs 600 --drain-secs 300 --poll-secs 6` and about 9 IDAG. They used a debug build, which is too slow to offer 200 a second; build with `--release`. Run 8 used `--senders 8192 --rates 50,100,150,200 --phase-secs 300 --drain-secs 300 --poll-secs 6` and about 11 IDAG. See the tool's header comment for every flag.
