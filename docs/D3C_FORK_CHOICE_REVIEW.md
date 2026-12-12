# D3c design review: fork-choice work across two streams

Status: proposal for review, 2026-12-05. No code changed yet. Revised after an independent read; claims are marked **verified** (checked in code), **reasoned** (follows from code, not run) or **uncertain**.

Update, 2026-12-09: Stream B now uses Argon2d, about 30 ms per hash on one core of a testnet node (`docs/STREAM_B_ARGON2D.md`). The Stream B figures below are B3MemHash's, as measured for this review.

## 1. Problem

Fork choice ranks blocks by "work": a block's work is its heaviest parent's work plus its own difficulty. Both streams add raw difficulty on the same scale, and difficulty counts hashes (`target = MAX / difficulty`, `pow::difficulty_to_target`). The two streams' hashes do not cost the same:

| | Stream A (Blake3) | Stream B (B3MemHash) |
|---|---|---|
| Cost per hash, measured (debug build, this PC) | 1.56 µs | 45.2 ms |
| Cost per hash, measured (release build, VPS, 1 core) | 0.28 to 0.32 µs | 8.7 to 9.2 ms |
| Cost ratio (release, VPS) | 1 | about 31,000 (28,500 to 31,800) |
| Target block time | 10 s | 5 s |
| Reward per second | 5 IDAG | 5 IDAG |

The release ratio was measured on 2026-12-06 (main `b2a077b`) with `examples/pow_ratio.rs`, which times the miner's own loop (`pow::mine_block`) for each stream at a difficulty no hash meets, single-threaded. Three rounds each on the two testnet hosts (both AMD EPYC 9354P, one core per container) gave 28,500 to 31,800, so about 31,000 (**measured**). This is honest CPU cost on one machine type, not attacker cost; see open question 1. Whatever its exact value, it is in the tens of thousands, so one Stream A block outweighs thousands of Stream B blocks and Stream B adds almost nothing to fork choice (**verified** from the formulas).

**Seen on the 3-node run across real hosts (2026-12-05, PR #36 build, 22 minutes).** One public node switched branches 112 times, undoing 732 blocks but applying only 537. Single switches looked like "undo 14, apply 1" and "undo 25, apply 4"; the largest undid 43 blocks (merge sets included, not selected-chain depth). All three nodes made the same switches at the same moments, so they agree; this is churn, not divergence.

**Main cause: a miner bug, not fork choice alone (verified mechanism, reasoned fit).** Stream A mines one template until it finds a solution: `mining.rs` calls `pow::mine_block` with no nonce limit, so it never picks up new tips. Stream B gives up after 400 nonces and rebuilds its template (`CpuBackend::mine`, `pow.rs`). With three nodes each node's expected Stream A solve time is about 30 s, and because mining is memoryless every Stream A block's parents are on average about 30 s stale. Under path work that block still beats the newer Stream B blocks it never saw. The numbers fit:
- 22 minutes is about 132 Stream A blocks, against 112 switches: about one switch per Stream A block.
- 43 undone blocks is roughly 2.4 minutes of template age, the tail of that distribution.
- Undone blocks come back through later extensions, which are not counted as switches, so undo exceeds apply.

**After step 1 (2026-12-06, main `b2a077b`, 24 minutes, same hosts).** With Stream A rebuilding its template every 2 s (PR #40), each node switched branches 30 or 31 times (112 before), undid 51 to 63 blocks in total (about 730 before) while applying 56 to 69, and the largest switch undid 4 to 12 blocks (43 before). Switches per mined Stream A block fell from about 0.53 (112 of 213) to about 0.15 (30 of 197). Undo is now below apply, so the stale-template explanation above fits (**measured**). The remaining switches are the race between blocks found at nearly the same time; Fork 1 is still needed because Stream B still barely counts.

**After Fork 1 (2026-12-06, main `dfbcc5c`, 24 minutes, same hosts).** The two public testnet nodes plus a third node on a desktop at half a CPU, from 20:23:45 to 20:47:45 UTC. Unlike the earlier runs, the third node joined a chain already at height 724 instead of all three starting at genesis.
- Each node switched branches 36 to 39 times, undid 59 to 70 blocks in total and applied 75 to 90. The largest switch undid 3 blocks (4 to 12 after step 1), except one undo of 8 on the joining node: it mined 8 blocks on genesis before its first sync and dropped them for the heavier chain 17 s after starting (**measured**).
- Stream B now decides some switches: 1 or 2 per node went from a Stream A tip to a Stream B tip, against none in the step 1 run (**measured**).
- Switches per mined Stream A block rose from about 0.15 to about 0.23 (37 of 158, the joining node's 8 genesis blocks left out). With Stream B counting, blocks of both streams found at nearly the same time now compete, so more short switches are expected; the setup difference above also limits the comparison (**measured**, cause **reasoned**).
- No errors or panics on any node. Reading the tip before and after the balances, every tip seen on more than one node showed the same balances (34 readings, 6 tips). The minute-by-minute watch flagged 6 snapshots as mismatched, each by exactly one 25 IDAG reward on the node read last, which is a block landing between the tip read and the balance reads (**measured**).

`transition()` and `merge_set()` behave as designed: undo covers everything applied after the fork, apply covers only what the new branch adds, so "undo much larger than apply" is what a winner with a stale past looks like.

**Possible second cause (reasoned, not measured).** `expected_difficulty` walks each block's whole past, merged blocks included, so two competing Stream A blocks with different pasts get slightly different difficulties. A few percent of Stream A difficulty equals thousands of Stream B blocks, so under path work that difference can decide between them regardless of staleness.

**Why it matters.**
- Stream B, half the emission, barely counts toward fork choice. Security rests on Stream A alone, while Stream B rewards keep being undone and re-applied.
- A switch that would undo more than `MAX_REORG_UNDO` (200, `blockchain/mod.rs`) is refused, and the block is removed (`accept_block` calls `remove_tip`), so every later block built on it fails as an unknown parent. A node that refuses a switch the others take is split from them for good (**verified**). Three nodes on short links reached 43; more miners or higher latency could reach 200.
- GhostDAG's own ordering, used for finality and pruning, sorts blue blocks by work (`sort_ordering`), so work churn moves it too.

## 2. Emission hole (separate from fork choice, affects every option)

**Merge and reward verified by test** (`test_old_private_branch_is_merged_with_full_rewards`: a branch forked from genesis is merged 20 blocks later and each of its blocks pays a full reward). The cost advantage is reasoned, not run. Every merged block pays its full reward when executed (`credit_coinbase`). A block needs only one parent within `MAX_PARENT_AGE` (100,000 blocks) of its own number, and `merge_set` has no size limit. An attacker can fork privately from far back, space timestamps 30 s apart so Stream B difficulty falls to its floor (`INITIAL_DIFFICULTY_B = 32`), mine many floor-difficulty blocks, then merge them all with one block that also has a recent parent. Each of those blocks earns a full Stream B reward at a fraction of honest cost, and the huge merge set is also a denial of service on every node that executes it.

None of options A to F below closes this. It needs a merge depth bound (a block may not merge blocks older than a fixed age relative to its selected chain), a merge set size limit, and, once a k-cluster rule exists, no reward for red blocks. It should become a test now, before any fork.

**Status (merge bounds done, ahead of Fork 1).** `CanonicalDag::check_merge_bounds` refuses a block whose parents, or the parents of any block in its merge set, are more than `MERGE_DEPTH` (200 block numbers, about 10 minutes) below its selected parent, or whose merge set holds more than `MERGE_SET_LIMIT` (100) blocks. 10 minutes rather than an hour: within 10 minutes a private branch barely lowers its difficulty, while an hour would allow about 120 floor-difficulty Stream B blocks. The test is now `test_old_private_branch_cannot_be_merged`. The reward side stays open until red blocks pay nothing (Fork 3).

## 3. How it works today

- `GhostDAG` (`consensus/mod.rs`): `block_work` is the header difficulty; `blue_work` is the heaviest blue parent's `blue_work` plus `block_work`; `fork_choice_cmp` ranks by `blue_work`, then blue score, timestamp, hash. A block is blue if it has a blue parent, so in practice every block is blue: there is no k-cluster rule.
- `CanonicalDag` (`consensus/order.rs`), which drives execution (D3b): the same path work. The applied order is the best tip's selected chain, each chain block after its merge set (sorted by work). `transition` undoes everything applied after the fork on the selected chain.
- Miners take the top k GhostDAG tips as parents (`get_tips`, k = 4 by default); lower-ranked tips are not referenced.
- GhostDAG also has its own work paths, kept equal to CanonicalDag's by an equivalence test, and prunes by work rank.

## 4. Goals and constraints

1. Both streams count toward fork choice in proportion to what an attacker pays to produce them.
2. A block that ignores recent blocks loses to one that includes them, so stale blocks stop causing deep switches.
3. Work stays a measure of real hashing: a private branch cannot gain weight by mining many cheap blocks.
4. Every node computes the same result from the block's past alone (consensus rule; the testnet relaunch allows a hard fork).
5. Incremental cost per new block stays small, and bounded.

## 5. Options

### 0. Fix the Stream A miner (no fork)

Rebuild the Stream A template when the tips change, as Stream B already does on a nonce budget. Not a consensus change.

- If the miner bug is the main cause, switches should fall from about one per Stream A block to near zero, with no change to fork choice.
- Does not meet goal 1: Stream B still barely counts, and an attacker can still mine stale Stream A blocks on purpose. It separates the miner bug from the consensus problem so the later steps can be judged on real numbers.

### A. Fixed stream weight

`block_work = difficulty × w(stream)`, with `w(A) = 1` and `w(B) = K`, K a consensus constant near the cost ratio.

- Small change (`block_work`, and the work in `CanonicalDag::insert`). Meets goal 1 on the hardware K was measured on, and goal 3 within each stream.
- Does not meet goal 2 by itself: path work still lets a stale heavy block win.
- K bakes in a hardware assumption about the attacker, not the honest miner. B3MemHash is not memory-hard (D7), so GPU or ASIC miners could make Stream B far cheaper than K says. Blake3 ASICs exist (Alephium); whether they fit this preimage is **uncertain**. A wrong K brings back single-stream security, in either direction.
- K also changes execution order, because `merge_set` sorts by work.

### B. Normalize each block by its stream's expected difficulty

`block_work = difficulty / expected_difficulty(stream, past)`, so every block is worth about 1.

**Rejected.** Work becomes a block count. An attacker on a private branch lowers both streams' difficulty and outweighs the honest chain with many cheap blocks. Breaks goal 3.

### C. Work over the whole past (blue work)

`blue_work(X) = blue_work(selected parent) + work of the blues in X's merge set + work(X)`, as GhostDAG defines it. Until there is a k-cluster rule every block is blue, so this is the total work in X's past.

- Meets goal 2: a block that misses recent blocks lacks their work and ranks lower.
- The merge set is already computed for execution (`CanonicalDag::merge_set`), but it becomes consensus-critical for fork choice, so it needs the size limit from section 2.
- Does not meet goal 1 by itself: a stale Stream A block missing a few Stream B blocks still wins.
- With every block blue, an attacker's parallel blocks count in full once merged. A k-cluster rule bounds that (Option D).
- GhostDAG and CanonicalDag would each need the new rule, and their work paths differ in detail. Safer to have one implementation: GhostDAG reads work and tips from CanonicalDag.
- Committing `blue_work` in the header and validating it (as Kaspa does) makes it checkable without the full past and answers the pruning question below.

### D. k-cluster blue set (the original D3c item)

Mark a block red if adding it would give a blue block more than k blues in its anticone, count only blue work, and pay no reward for red blocks.

- Bounds how much a withholding attacker's parallel structure can add, and with no red rewards closes the emission hole's reward side.
- The largest change: anticone bookkeeping per block, a re-derivation of the ordering and its tests.
- k must come from the measured anticone distribution. With today's stale Stream A templates honest anticones are around 10 blocks, so a single-digit k would turn honest blocks red. Fix the miner first, then measure.
- k counts blocks while weight counts work, so cheap Stream B blocks could fill the k budget ahead of heavy Stream A blocks (**uncertain**).
- Does not touch the scale problem (goal 1).

### E. Dynamic stream ratio from a long window

Like A, but K is the ratio of the two streams' average difficulty over a long window of the block's past.

- Adapts as hardware changes, unlike A.
- This is B with a long window: by construction each stream gets half the weight, which favours an attacker on whichever stream is cheaper for them. The window is also in the attacker's control on a private branch. Not recommended.

### F. Leave as is

Nodes agree; churn and single-stream security remain, the 200-block limit can turn churn into a permanent split under more load, and the emission hole stays open.

### Prior art

- Kaspa: blue work committed in the header, merge set size limit, merge depth bound, no reward for red blocks.
- Myriadcoin: multi-algorithm work as a geometric mean across algorithms, so an attacker needs a majority on each (details **uncertain**).
- Verge: timestamp attacks against per-algorithm difficulty adjustment. Worth a test case here, since each stream has its own LWMA.

## 6. Recommendation

Three steps, each its own PR with tests and a live 3-node rerun:

1. **No fork: measure, then fix the miner (option 0).** Log, for each switch, the stream, difficulty and age (now minus timestamp) of the old and new tip. Make Stream A rebuild its template at least every 2 s (`STREAM_A_TEMPLATE_REFRESH`), so its parents are never more than about 2 s plus propagation behind. Rerun. Add the emission attack from section 2 as a test now: it pins today's behaviour and must be inverted by step 2.
2. **Fork 1: C + A + merge bounds.** Whole-past work with `blue_work` committed in the header and validated; one implementation shared by GhostDAG and CanonicalDag; a merge set size limit and a merge depth bound (done ahead of the fork: 100 blocks, 200 numbers or about 10 minutes); a fixed Stream B weight K from a release-build measurement on the VPS, written up as an assumption about attacker cost with a re-check trigger (D7 work, or GPU or ASIC miners appearing).
3. **Fork 3: D.** k-cluster blue set, no reward for red blocks, k from the measured anticone distribution after step 1.

B and E are not recommended. Revisit E only if K is shown to drift in practice.

**Status (Fork 1 step 1, 2026-12-06).** Landed: whole-past work with a fixed Stream B weight (options C and A).
- A block's own work is its difficulty times its stream's weight (`consensus::order::own_work`): 1 for Stream A, `STREAM_B_WORK_WEIGHT` for Stream B (31,000 under B3MemHash; 22,000 at the switch to Argon2d; 1,000,000 since the attacker-cost calibration, see `docs/STREAM_B_ARGON2D.md`). Stream C has no proof of work and every accept path refuses it; if one were ever ranked it would count as 1, whatever difficulty it declares.
- A block's work is its selected parent's work, plus the own work of every block in its merge set, plus its own (`consensus::order::cumulative_work`). With every block blue that is the total work of the block and its whole past, each block counted once.
- One implementation: `CanonicalDag` and `GhostDAG` both call `cumulative_work`, and `check_merge_bounds` uses the same merge set walk. GhostDAG keeps its own blue set, window and pruning; it now caches the header fields the rule reads.
- Cost: the walk covers the merge set and the selected parent's past down to the lowest score it meets. For a block that passed the merge bounds that is at most `MERGE_DEPTH` scores and `MERGE_SET_LIMIT` merged blocks; a block on one parent costs one step.
- The section 8 test is `stale_stream_a_block_loses_to_newer_stream_b_blocks` in `order.rs`. The equivalence test now runs on random DAGs with both streams, merges and two arrival orders.

**Status (Fork 1 step 2, 2026-12-06).** Landed: the work is committed in the block header and validated.
- `BlockHeader.cumulative_work` (u128) holds the block's work under the step 1 rule. The proof-of-work hash (`pow::pow_preimage`), the signed header (`calculate_signing_hash`) and the header hash all cover it, so changing it breaks the work and the signature. Every block hash changes, genesis included, and data written before the fork does not load.
- The miner sets the field when it builds a template, from `Blockchain::expected_cumulative_work` for the chosen parents, the stream and the difficulty.
- Every accept path (mined locally, gossip, sync, shards) ends in `Blockchain::accept_block`. Once the parents are known and the merge bounds pass, it computes the work over `CanonicalDag` and refuses a block whose header says anything else (`BlockchainError::UnexpectedCumulativeWork`). That happens before the block enters the DAG, is executed or is stored, so a refused block never moves the best tip. Genesis is checked like any other block: its work is its own work.
- Fork choice still reads the work computed when the block is inserted, which the check has just shown equal to the header. Reading the header field instead would remove no code.
- GhostDAG's rebuild paths (`update_blue_set`, `rebuild_from_scratch`, and a start without a checkpoint) now score blocks parents first, the score `CanonicalDag` gives. They used to score in BFS order, so a block reached first through a short path could get a score no higher than a parent's. The merge set walk relies on scores rising from parent to child, and the rebuilt work could differ from `CanonicalDag`'s.

Fork 1 is complete: the live 3-node rerun is recorded in section 1 ("After Fork 1"). Left for Fork 3: the k-cluster blue set and no reward for red blocks. `MAX_REORG_UNDO` and difficulty adjustment are unchanged.

**Fork 3 design (2026-12-06; built 2026-12-09, see `docs/D3C_FORK2_BUILD.md` section 0).** Called Fork 2 until 2026-12-08, when the Argon2d genesis restart (testnet13) took that name. Option D, with these parts decided. As built, the `consensus_version` field below was dropped: D-1's network era (chain ID, genesis, data-dir stamp, handshake capability) already keeps era-2 blocks, data and peers out.

- **Red blocks are applied and mint nothing.**
  - A red block keeps its place in the order and its transactions execute as they do today.
  - `credit_coinbase` pays it no subsidy, and its coinbase share of fees is burned with the rest.
  - A block's colour is fixed by the chain block that merges it. A reorg that makes a red block blue undoes and reapplies it through `transition` as usual, now with its subsidy.
  - This differs from Kaspa on one point: Kaspa pays red blocks' subsidy and fees to the merging block. Here that would give mergers a reason to collect red blocks, which is the emission path this fork closes.
  - Rejected: blue-only state, which skips red blocks' transactions entirely. It drops users' transactions unless they are put back in the mempool, and it changes execution far more.
- **Classification is GHOSTDAG's full k-cluster check.** A merge-set candidate is blue only if two conditions hold:
  1. at most k blue blocks are in its anticone;
  2. adding it gives no blue block in that anticone more than k blues in its own anticone.
- **How classification runs:**
  - Candidates are taken in a fixed topological order: score, then hash.
  - Merge-set blocks already found blue in the same pass count toward later candidates' anticones.
  - Each block stores its selected parent, its merge-set blues and reds, and the blue anticone sizes, as Kaspa does. Nothing stores a full blue set per block.
  - One implementation serves both `CanonicalDag` and `GhostDAG`, as `cumulative_work` does now.
- **Work counts blue blocks only.** A block's work is its selected parent's work, plus the own work of its merge-set blues, plus its own. The header commits it in `cumulative_work`, and every accept path checks it as Fork 1 does. The fork-choice key keeps its form.
- **Header version:**
  - A new `consensus_version` header field is covered by the header hash, the signed header and the PoW preimage.
  - A missing field reads as 1; any value but the current one is refused.
  - It is needed because Fork 3 leaves genesis work unchanged, so without a new hashed field Fork 1 data and peers would share the new genesis.
  - It is separate from `hash_version`, which selects the PoW algorithm by governance. The P2P handshake should also carry it, so mismatched peers fail early.
- **Checkpoint:** the GhostDAG checkpoint (`consensus/storage.rs`) gets a version. A restart rebuilds the classification parents first and refuses a result that differs from the checkpoint.
- **k is measured, not guessed:**
  - Shadow mode first: classify with k unlimited, so consensus is unchanged, and record a histogram of anticone sizes. This runs offline, so the node is unchanged: `cargo run --release --example ghostdag_shadow -- <data_dir>` replays a stopped node's stored DAG through `consensus::kcluster`, prints the k each merged block needed (p50 to p99.9 and a histogram by stream), and counts the red blocks in the best tip's past for a list of k values.
  - Run 3 nodes for at least 24 hours, then choose k from the 99.9th percentile plus a margin, and record it here with re-check triggers (D7, GPU or ASIC miners, more nodes).
  - Then set k and the version, and restart from genesis.
  - **First reading (2026-12-07, 2 nodes, measured).** Run on a copy of one public node's sled data (node stopped for 7 s to copy it), main `65696ff` plus the depth output (PR 101).
    - Data: 23,657 blocks (A 7,847, B 15,810) over 22.2 h, including the 3-node run on 2026-12-06. The best tip's past merges 6,891 blocks.
    - k needed by merged blocks: p50 2, p90 3, p99 7, p99.9 31, max 32.
    - Check depth (heights below the selected parent the check read): p50 1, p90 3, p99 6, max 26.
    - Every block needing more than k = 7 was mined during a known event (matched by time):

      | When (UTC) | Blocks | Max k | Max depth | Event |
      |---|---|---|---|---|
      | 12-06 19:30 | 17 | 31 | 21 | Chain start after the Fork 1 restart, before the nodes peered |
      | 12-06 20:30 to 20:40 | 3 | 8 | 7 | The 3-node run (third node on a desktop) |
      | 12-07 04:10 | 34 | 32 | 26 | The rejoin freeze |
      | 12-07 05:30 | 6 | 15 | 13 | The testnet5 restart |

    - Red blocks in the best tip's past by k: 4 gives 206 (0.87%), 6 gives 64, 8 gives 51, 12 gives 47, 16 gives 42 (0.18%), 32 gives 0. Above k = 8 the reds are the partition and restart blocks.
    - **Reading (reasoned):** steady-state traffic needs k of about 8 on 2 or 3 nodes; partitions and restarts drive the tail. Under Fork 3 a rejoining minority loses its excess blocks' subsidy but not their transactions, which is the intended cost of a partition, so k should cover steady state with a margin, not the partition tail. The deepest check, 26, is far below `MERGE_DEPTH` (200), so a depth bound of 200 leaves wide room.
    - **Provisional:** k = 16, depth bound 200. Final values wait for the 24-hour 3-node run, which should include a third node on a slower or more distant link, since anticones grow with latency. This data was mined with every block blue and miners naming at most 4 parents, which also shapes anticones.
  - **Second reading (2026-12-08, 2 nodes, measured, roadmap 2.1a).** Same method on node B (stopped 14 s), testnet12, main `9dc9d3f`. Full output of both readings, with the k and depth histograms by stream: `docs/fork2-shadow/`.
    - Data: 33,440 blocks (A 11,069, B 22,371) over 31.2 h, a superset of the first reading. The best tip's past merges 9,856 blocks.
    - k needed: p50 2, p90 3, p99 7, p99.9 31, max 32. Check depth: p50 1, p90 3, p99 6, p99.9 26, max 26 (A 26, B 26). Unchanged from the first reading.
    - New tail since the first reading, matched by time:

      | When (UTC) | Blocks | Max k | Max depth | Event |
      |---|---|---|---|---|
      | 12-07 20:30 | 27 | 28 | 26 | testnet8 switch (both nodes restarted) |
      | 12-07 22:30 | 5 | 9 | 7 | testnet10 switch |
      | 12-08 00:00 | 4 | 8 | 8 | testnet11 switch and a second node A restart |
      | 12-08 00:40 | 1 | 8 | 4 | None found: the one steady-state block above 7 |

    - Outside restarts and partitions, the highest k any merged block needed is 8: three blocks during the 3-node run and the one at 00:40. 99.0% of merged blocks need 7 or less.
    - Red blocks in the best tip's past by k: 4 gives 279 (0.84%), 8 gives 72 (0.22%), 16 gives 61 (0.18%), 24 gives 43, 32 gives 0. Every block needing more than k = 8 falls in a restart or partition window in the two tables.
    - Stream B is 67% of all blocks but 90% of merged blocks, since it comes twice as often and so runs parallel more often. It is 86% of the blocks needing k above 3, slightly below its merged share. k is driven by block count, as the caveat in section 4 of D3C_FORK2_BUILD.md expected, not by a Stream B anomaly.
  - **Proposed values (from both readings).**
    - **k = 16.** Twice the steady-state maximum (8), and 2.3 times the p99 (7). The margin covers the withholding effect in D3C_FORK2_BUILD.md section 4 (an attacker who widens honest anticones) and some growth in latency. It does not try to cover restarts: blocks mined while nodes were apart lose their subsidy, not their transactions, which is the intended cost.
    - **Check-depth bound D = 200** (`MERGE_DEPTH`). The rule in D3C_FORK2_BUILD.md section 4 gives max(2 x 26, 200) = 200. The deepest check ever measured, 26, came from the 12-07 freeze and the testnet8 restart; p99 is 6.
    - **Re-check triggers:** a third node on a slower or distant link (the 24-hour 3-node run is still open), more than about 5 miners, GPU or ASIC miners on either stream, a change to the 4-parent limit, or a measured p99 above 8. Rerun the tool on a stopped copy and compare with `docs/fork2-shadow/`.
    - Rerun: `cargo run --release --example ghostdag_shadow -- <copy of a stopped node's data dir>`. Copy the sled files only (`conf`, `db`, `blobs`, `snap.*`), not the node keys.
  - **Third reading (2026-12-11, 3 nodes, 24 hours, measured, roadmap brief 8).** Run on a copy of the desktop node's sled data after the 24-hour run (2026-12-10 22:38 to 2026-12-11 22:38 UTC) on the era-3 testnet (testnet14, k = 16 live), built from the code it ran. Full output and event table: `docs/fork2-shadow/2026-12-11-testnet14.md`.
    - This run shows honest parallelism only: three honest nodes, two public and one desktop node capped at half a CPU core. It is not a test of deliberate parallel mining or block withholding.
    - Data: 46,579 blocks (A 15,350, B 31,229) over 64.5 h, all of era 3. The best tip's past merges 12,827 blocks.
    - k needed: p50 1, p90 3, p99 6, p99.9 37, max 63. Check depth: p50 1, p90 3, p99 5, p99.9 35, max 49.
    - Outside the windows when the desktop node was starved (its own log has gaps of 25 to 74 s from 03:49 to 04:55 and from 12:43 to 12:48 UTC), the highest k any merged block needed is 12. Inside them it reached 63 (depth 49) and 24.
    - Red blocks in the best tip's past by k: 8 gives 46 (0.099%), 16 gives 24 (0.052%), 24 gives 19 (0.041%), 32 gives 19.
  - **Decision (2026-12-11): k = 24 and D = 200, from era 4.**
    - k = 24 keeps the rule behind k = 16: twice the steady-state maximum, now 12 with a third, slower node. At k = 16 the margin over that maximum would be 1.3 times, too little to cover the withholding effect in D3C_FORK2_BUILD.md section 4. It turns 5 fewer blocks red than k = 16 on this data.
    - D stays 200: the rule in D3C_FORK2_BUILD.md section 4 gives max(2 x 49, 200) = 200.
    - The re-check triggers above stand. The 3-node trigger is now met; the others (more than about 5 miners, GPU or ASIC miners, a change to the parent limit, a measured p99 above 8) are not.
- **Cost:** the classification walk must stay bounded per block. It is not yet shown that the merge-depth floor bounds the anticone check, since a blue block a little below the floor can still sit in a candidate's anticone (open question 5). Until that is proven, use a reachability index or refuse the block. A walk cap that silently skips blocks would change the rule.
- **Tests to add:**
  - k + 1 parallel blocks stay blue, since each has only k in its anticone;
  - k + 2 make exactly one red;
  - the second-condition case: a candidate that passes the first check but would push an existing blue past k;
  - a red block's transactions apply and mint nothing;
  - a revived block is paid once;
  - no stray `merge_set` path changes a block's colour;
  - an old-version block and old data are refused;
  - GhostDAG and CanonicalDag agree on random DAGs with red blocks;
  - a checkpoint rebuild on a non-linear DAG.

An external design review of Fork 3 (Manus AI, 2026-12-06) was checked against this code before these decisions. Its overall plan matches the above. Its classification code missed condition 2, and its final version did not count merge-set blues against each other, so any number of parallel blocks stayed blue. Do not start from that code.

## 7. Open questions

1. K: settled 2026-12-08 from attacker cost on both streams. Honest CPU cost is about 110,000, but GPUs gain far more on Blake3 than on Argon2d, so with GPUs on both streams one Stream B hash costs about 0.8 to 5 million Stream A hashes: K is 1,000,000. An earlier value, 22,000, divided the CPU ratio by an assumed GPU gain on Argon2d and left Stream A at CPU cost, which made Stream B count for too little. Re-check if an ASIC appears that can mine Stream A, if a hardware figure moves the ratio by more than 2x, or when the Stream B parameters change (`docs/STREAM_B_ARGON2D.md`).
2. Should the weight follow cost or reward share? Both streams emit 5 IDAG/s, which matches cost only if miners split spending evenly.
3. Merge depth bound and merge set limit: decided, 200 block numbers and 100 blocks. The depth rule is stricter than `MAX_PARENT_AGE` (100,000), which is left in place but no longer binds.
4. Pruning: with `blue_work` in the header, how does a node validate it for blocks near the retained-window edge? Answered for now (Fork 1 step 2): there is no edge. `CanonicalDag` never drops a block. `red_blocks_to_prune` has selected nothing since D3b-3, a restart rebuilds the set from every stored block, every accept path requires all of a block's parents, and snapshot restore is refused. The set therefore holds the whole past of every block it is asked about, and the header work is validated for every block. GhostDAG's retained window plays no part in the check (its own totals count pruned blocks as zero, so they are not compared with the header). Still open: a design that prunes blocks or syncs from a snapshot needs a rule for a block whose past is not held, for example trusting the committed work at or below a validated pruning point, as Kaspa does. No such rule exists yet, and none should be added without a decision.
5. Fork 3 cost bound: can the anticone check stop at `score(SP) - MERGE_DEPTH`? Settled by rule (2026-12-09): red by depth. A candidate whose check would read below `score(SP) - KCLUSTER_DEPTH` (200) is red, so the check is bounded by construction rather than by proof. The deepest check measured on the testnet is 26.
   - The merge bounds limit the blocks the new block's walk reaches, but not older blue blocks in its selected parent's past.
   - Example: a block merged by a chain block just below SP only had to be within `MERGE_DEPTH` of that chain block's selected parent, so it can sit just under the floor and still be in a candidate's anticone.
   - Either prove a floor that is enough, or keep a reachability index as Kaspa does.

## 8. How to check

- Step 1 metrics: switches per Stream A block, total undo against total apply, a template-age histogram, maximum merge set size, an anticone size histogram, and a counter for GhostDAG and CanonicalDag disagreeing on the best tip. Compare with the 2026-12-05 run (112 switches, 732 undone, 537 applied, largest 43).
- Unit test in `order.rs`: a Stream A block on stale tips against a newer branch with several Stream B blocks. Today the stale block wins; after step 2 it loses and the switch undoes nothing.
- Emission test: a private floor-difficulty branch merged by one block; after step 2 the merge is refused.
- Equivalence: GhostDAG and CanonicalDag agree on work and best tip for random DAGs (extend the existing test).
