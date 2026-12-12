# D3c Fork 3 build: k-cluster blue set

Status: **live.** Built in PR 138 (2026-12-09), on main `89f7e68`; running on the public testnet since the era-3 genesis restart at 06:17 UTC on 2026-12-09 (image testnet14, main `4cf8dca`), with the rest of era 3. k = 16 went live before step 3 below (the 24-hour 3-node run and a shadow reading on Argon2d-era data). Step 3 was done on 2026-12-11 and set k = 24 from era 4. The proposal below is kept as written on 2026-12-07 (main `65696ff`); section 0 says what was built and where it differs.

## 0. As built (2026-12-09)

PRs 1 and 2 of section 6 landed earlier: the tip set and the `max_parents` rename, the shadow tool's depth output and two readings (`docs/fork2-shadow/`). One DAG (section 3.1) landed as roadmap 2.1b (PR 120), with `CanonicalDag` held inside `GhostDAG`. This change is PR 3.

Decided on 2026-12-09:
1. **Red by depth** (section 3.4) with D = 200 (`KCLUSTER_DEPTH`).
2. **k = 16** (`KCLUSTER_K`) from the two readings. The 24-hour 3-node run (2026-12-11) raised it to 24, from era 4 (D3C section 6).
3. **No `consensus_version`, ALPN or DB-version bump** (section 3.7). D-1 (PR 134) already gives era 3 its own chain ID, genesis, data-dir stamp and handshake capability, so era-2 blocks, data and peers are refused without them.
4. **Binary `Hash`/`Address` encoding** (section 5): its own PR, same restart.

What changed in the code:
- `consensus::kcluster::KCluster` is the DAG's storage: header fields, classification, child counts and the tip set. `CanonicalDag` wraps one, so colour, blue work, score, order and tips come from one copy. `KCluster::classify` classifies a would-be block without adding it; `CanonicalDag::work_for` uses it, so the header check and the miner's `expected_cumulative_work` give blue work.
- Red by depth: a candidate is red if its check would read a block more than D heights below the selected parent (a chain block or a blue it compares). Every ancestor walk then stays within D, since `is_ancestor` walks only down to the height it looks for. With `UNBOUNDED_DEPTH` the shadow tool measures as before.
- The execution order takes each merge set by score then hash, from the stored classification (the walk the classifier used), instead of by work then hash.
- `Transition` gains `red`: the applied blocks their merging chain block made red. `follow_transition` passes each block's colour to `apply_block`, and `credit_coinbase` pays a red block nothing and burns its coinbase share of fees.
- Each block stores its blue and red counts along the selected chain. `GhostDAG`'s blue and red counts now cover the best tip's past; `CanonicalDag::is_blue` answers in the best tip's view (a block not yet in that past counts as blue until it is merged).
- The miner's log says "reward if blue".

Tests: a reference classifier written from the definition (explicit past and anticone sets, Kaspa's k + 1 merge-set cap) agrees on 120 random DAGs with k 0 to 6; red by depth on both sides of the bound; counts and tip removal; transitions carry colours through random arrival orders and switches, and `resync` gives the same reds; k + 2 parallel blocks at k = 16 make one red; on a chain, the red block's transaction applies, its miner gets nothing, its fee share is burned and its work is left out.

Not done here: the reorg-pays-once test at the chain level (the transition test covers recolouring; undo already restores the coinbase and burned totals), and persisting the classification (it is rebuilt from stored blocks at start, cheap at testnet size).

The rules of Fork 3 were decided in `docs/D3C_FORK_CHOICE_REVIEW.md` section 6 (PR 73): red blocks' transactions are applied, red blocks mint nothing, only blue work counts, classification is GHOSTDAG's full two-condition check, and a `consensus_version` header field defaults to 1. This document does not reopen those. It decides how to build them: where the classification lives, how a block's colour reaches the payout, how the check stays bounded, how k gets chosen, and the order of the PRs.

Claims are marked **verified** (read in the code at `65696ff`), **reasoned** (follows from the code, not run) or **open**.

## 1. Where things stand

- Every block is blue. `GhostDAG` marks a block blue if it has a blue parent (**verified**, `consensus/mod.rs`).
- Fork choice, execution order and the header work check all run on `CanonicalDag` (`consensus/order.rs`). Work is Fork 1's whole-past work: selected parent's work, plus the own work of every merge-set block, plus the block's own (`cumulative_work`). `GhostDAG` calls the same function through the `WorkSet` trait but keeps its own blue set, scores, ordering and checkpoint (**verified**).
- `consensus::kcluster::KCluster` implements both k-cluster conditions, stores anticone sizes per block as Kaspa does, and counts merge-set blues chosen earlier in the same pass (**verified**). It is used only by `examples/ghostdag_shadow.rs`. The shadow tool has never been run on live node data, so k is still unmeasured (**verified**: no results in the repo or the run logs).
- Every executed block except genesis gets its full subsidy and coinbase fee share (`Blockchain::credit_coinbase`, **verified**).
- `GhostDAG::get_tips` scans the whole blue and red set and asks storage for each block's children: O(n) sled reads per call (**verified**, `consensus/mod.rs:1007`). `CanonicalDag` already counts each block's children.
- The P2P ALPN is `irondag/5` (D5-5; it was 4 when this plan was written) and the database version is 2; a node refuses a data dir with another version (**verified**, `quic_transport.rs:87`, `storage.rs:33`).

## 2. Goals and non-goals

Goals:
1. The Fork 3 rules from D3C section 6, with every accept path checking them.
2. One implementation of classification and work, so no two structures can disagree.
3. A per-block cost bound that is part of the rule, not a cap that silently skips blocks.
4. k chosen from measured honest anticone sizes before the fork ships.
5. A clean testnet restart from genesis that old data and old peers cannot join.

Non-goals: pruning, snapshot sync, difficulty changes, `MAX_REORG_UNDO`, the Stream B weight (open question 1 in D3C), and any PoW change (D7).

## 3. Design

### 3.1 One DAG: classification moves into `CanonicalDag`

`CanonicalDag` gains the per-block classification that `KCluster` computes today: selected parent, merge-set blues and reds, blue anticone sizes, blue work and score. `KCluster`'s check moves into `order.rs` (or `CanonicalDag` holds a `KCluster`); either way there is one copy of the data.

`GhostDAG` stops classifying. Its `is_blue`, `is_red`, blue and red counts, blue work, blue score and tips read from `CanonicalDag`. Its own rebuild paths (`update_blue_set`, `update_blue_set_incremental`, `recompute_blue_work`, `rebuild_from_scratch`) and the blue-set part of its checkpoint are deleted. It keeps block storage, children lookups and finality, now driven by the canonical selected chain.

Why: Fork 1 already shares the work function, but with Fork 3 the work function needs classification state. Sharing the function would mean two copies of that state, kept equal by a test. One copy removes the equivalence problem instead of testing for it.

`GhostDAG` and `CanonicalDag` live behind different locks today (`ghostdag: Arc<RwLock<GhostDAG>>`, shared with the miner; `dag` inside `Blockchain`). The miner reads tips through `GhostDAG`. The simplest wiring is for `Blockchain` to answer tip and colour queries from `dag` and for the miner to ask `Blockchain`, which it already does for `expected_cumulative_work`. Working out the exact lock path is part of PR 1.

### 3.2 Tips in O(1)

`CanonicalDag` keeps a set of blocks with no children, updated in `insert` and `remove_tip` from the child counts it already has. `get_tips` returns the top entries of that set by fork-choice key, with no storage reads. This is the tips item from the hardening list; it does not change consensus and ships first (PR 1).

While here, rename `GhostDAG.k` (the cap on parents a miner names, default 4) to `max_parents`, so k means only the k-cluster parameter.

### 3.3 Classification

For a new block with selected parent SP (most blue work, then score, timestamp, hash, the fork-choice key that exists today):

- The merge set is the block's past outside SP and SP's past, as `merge_set_within` finds it today.
- Candidates are taken in one fixed order: score, then hash. Score is the block number, which rises along every parent edge, so this is topological (**reasoned**, D3C validation section 3, C3).
- Each candidate is blue only if both GHOSTDAG conditions hold, with merge-set blues already chosen in this pass counted. This is `KCluster::check` as it stands.
- SP is blue in the block's context; the block itself is blue in its own context.

**Execution uses the same merge-set order.** Today `CanonicalDag::order` sorts the merge set by work, then hash. Under Fork 3 a block's colour and its place in the order come from the same walk, so the order changes to score, then hash. It is a state-order change, which is free only because the testnet restarts from genesis.

### 3.4 The cost bound: red by depth

Open question 5 in D3C: the check walks SP's selected chain back until it reaches a chain block in the candidate's past. The merge bounds limit the merge set, but not how far back that meeting point sits, so no fixed floor is proven (**open**).

Rule: a constant `KCLUSTER_DEPTH` (D). If a candidate's check reaches a chain block whose score is below `score(SP) - D` before it settles, the candidate is **red**. The ancestor checks inside it (`is_ancestor`) stop at the same floor and count "not found" as "not an ancestor".

Why red rather than refusing the block:
- It is a total, deterministic function of the DAG, so every node gets the same answer.
- It is the conservative direction: a red block still has its transactions applied, and only loses its subsidy and its work. A refusal would split a node from peers that accepted the block and would need the miner to avoid such parents in advance.
- The cost per block becomes bounded: at most D chain blocks, each with at most `MERGE_SET_LIMIT + 1` blues, and ancestor walks within a band of D scores.

D comes from measurement (section 4). Its floor is `MERGE_DEPTH` (200); if honest blocks need more, D is set from the measured maximum with a margin. A reachability index, as Kaspa uses, can later make the same check faster without changing its answer. It is an optimisation, not part of this fork.

### 3.5 Work

A block's work is its selected parent's blue work, plus the own work of its merge-set blues, plus its own. `own_work` and the Stream B weight do not change. The header commits it in `cumulative_work` and `accept_block` checks it before the block joins the DAG, as Fork 1 does. `work_for` classifies the would-be block without inserting it, so the miner's `expected_cumulative_work` keeps working.

A child's work still exceeds each parent's: it is at least its selected parent's work plus its own work, which is at least 1 (**reasoned**). So fork choice and the work-ordered code that relies on that stay correct.

### 3.6 Colour reaches the payout

A block's colour is fixed by the chain block that merges it (D3C section 6). That chain block comes after the block in the order, so the colour has to travel with the order:

- `CanonicalDag::order` and `Transition::apply` carry `(hash, blue)` instead of a bare hash.
- `follow_transition` passes the flag to `execute_block`, which passes it to `credit_coinbase`.
- `credit_coinbase` for a red block pays no subsidy and adds the coinbase fee share to the burned fees. Genesis still pays nothing. Blue blocks are unchanged.
- Undo needs nothing new: the undo record already restores the coinbase balance and the burned total (**verified**, `BlockUndo`, `revert_block_state`).

A reorg that changes a block's colour also moves its merging chain block. That chain block is after the fork point, and the block, which is in its merge set and not in the past of the fork point, is applied after the fork point too. So `transition` undoes and reapplies it with the new colour, and its subsidy is paid at most once (**reasoned**; test below).

The miner's "actual reward" log line (`mining.rs:2959`) assumes the block is paid. It changes to say the reward depends on the block's colour.

### 3.7 Version and restart

- `BlockHeader.consensus_version: u8`, after `hash_version`, with `#[serde(default = "default_consensus_version")]` returning 1. `CONSENSUS_VERSION = 2`.
- Covered by the header hash, the signing hash and the PoW preimage, like `cumulative_work`.
- `validate_block_structure` and the sync variant refuse any other value. Genesis is built with 2, so its hash changes.
- `hash_version` stays the PoW algorithm selector; the two bytes mean different things.
- ALPN goes to `irondag/6` (D5-5 took 5), so an old node fails at the handshake instead of sending blocks that are refused one by one. This is the "carry it in the P2P handshake" item from D3C.
- `CURRENT_DB_VERSION` goes to 3, so an old data dir is refused at start with a clear message, as Fork 1 did.
- The `GhostDAG` checkpoint no longer stores a blue set. Classification is rebuilt from stored blocks at start, as `CanonicalDag::new` already rebuilds work today.

**Startup cost (open, small now).** Rebuilding means classifying every stored block at start. At about 15,000 testnet blocks that is cheap; at millions it is not. Persisting each block's classification in sled is the fix when it matters, and needs no rule change.

## 4. Choosing k and D

Steps 1 and 2 are done: two readings from node B (2026-12-07 and 2026-12-08, roadmap 2.1a) are in `docs/fork2-shadow/`, and the proposed values (k = 16, D = 200) are in D3C section 6. Step 3 was done on 2026-12-11 (`docs/fork2-shadow/2026-12-11-testnet14.md`): k = 24, D = 200. Steps:

1. **Extend `examples/ghostdag_shadow.rs`** to also print, per merged block, how deep the check walked (chain blocks and scores below SP). That measures D alongside k.
2. **First reading, now.** Stop one testnet node for a few minutes, copy its data dir, restart it, and run the tool on the copy. About a day of 2-node data. This is cheap and shows whether the numbers are in the range the design assumes. Needs your OK (a node restart).
3. **The 24-hour 3-node run** that D3C asks for, ideally with a third node on a different network, since anticones grow with latency. Needs your OK and a third machine.
4. **Pick values.** k = p99.9 of the measured `needs_k` plus a margin, at least 8. D = the deepest measured walk times 2, at least `MERGE_DEPTH`. Write both into D3C section 6 with the data and the re-check triggers (more nodes, GPU or ASIC miners, D7).

One measurement caveat stays open from D3C: k counts blocks while weight counts work, and Stream B blocks come twice as often. The tool reports `needs_k` by stream, so the run shows whether cheap Stream B blocks fill the k budget.

**Incentives (reasoned).** A miner who withholds blocks and releases them in parallel can enlarge honest blocks' anticones and push some of them red. Red honest blocks lose their subsidy, so k needs margin above the honest p99.9, not just the p99.9. The red-by-depth rule limits how far back a withheld structure can reach.

## 5. Same restart, separate PRs

The genesis restart is the cheap moment for other breaking changes. Each stays its own PR:

- **Binary encoding of `Hash` and `Address`.** They serialize as hex strings even in bincode. Branching on `is_human_readable()` keeps JSON as hex and stores each hash in 32 bytes instead of about 72, on disk and on the wire. Storage and wire break, so it rides the same DB version bump. Recommended. Built 2026-12-09 on branch `fork3/binary-encoding`; with no DB version bump (section 0), era 3 is what refuses older data and peers.
- **D5-5** (drop per-message Ed25519 signatures on gossip and sync, the Ed25519 node key and the TOFU maps). Done ahead of Fork 3 with its own ALPN bump, `irondag/5`.

## 6. PR plan

| PR | Content | Consensus change | Deploy |
|---|---|---|---|
| 1 | Tip set in `CanonicalDag`; tips read from it; `GhostDAG.k` renamed `max_parents` | No | Normal rolling update |
| 2 | Shadow tool reports check depth; first measurement written into D3C | No | None (offline) |
| 3 | Classification in `CanonicalDag`, red by depth, blue work, colour through the order to `credit_coinbase`, `consensus_version`, ALPN 6, DB version 3, `GhostDAG` reads from `CanonicalDag`, checkpoint without blue set, tests | Yes | Genesis restart of both nodes together |
| 4 | Binary `Hash` and `Address` encoding (optional) | Storage and wire | Same restart as PR 3 |

PR 3 is large. If review needs it smaller, it splits into 3a (classification and work with k = unbounded, so every block stays blue and nothing visible changes, plus the `GhostDAG` delegation) and 3b (k set, red payout, version bytes). 3a can deploy without a restart only if the merge-set order change is left to 3b.

## 7. Tests

From D3C section 6, kept:
- k + 1 parallel blocks all stay blue; k + 2 make exactly one red.
- The second-condition case: a candidate fine on its own that would push an existing blue past k turns red.
- A red block's transactions apply; it mints nothing; its coinbase fee share is burned.
- A block made blue by a reorg is paid once; undo and reapply leave balances and the burned total equal to a node that only saw the final DAG.
- An old-version block, old data and an old-ALPN peer are refused.
- A restart rebuilds the same classification as before it, on a non-linear DAG.

New:
- **Reference check.** A slow classifier written from the definition (explicit past and anticone sets, no stored sizes) agrees with the real one on random DAGs with k from 0 to 6, both streams, and two arrival orders. This replaces the GhostDAG/CanonicalDag equivalence test, which has nothing left to compare.
- **Red by depth.** A candidate whose check reaches below `score(SP) - D` is red; one that settles just above is classified normally.
- **Supply.** On random DAGs, the sum of balances plus burned fees equals the subsidies of blue blocks plus initial allocations.
- **Tips.** `get_tips` equals a brute-force scan on random DAGs, including after `remove_tip`.

## 8. Rollout and rollback

- Build one image from the merged PR 3 (and 4 if taken).
- Stop both nodes, move each data dir aside (keep it as the rollback copy), start both on the new image from an empty data dir, and check they peer and agree on the tip.
- The explorer reads the node's RPC and will show a chain starting again at height 0.
- Rollback: the previous image tag plus the moved-aside data dir on each host.

## 9. Decisions for you

1. One DAG (section 3.1): delete `GhostDAG`'s own classification and read everything from `CanonicalDag`. Recommended.
2. Red by depth (section 3.4) as the cost rule, instead of refusing blocks or building a reachability index first. Recommended.
3. Merge-set execution order changes to score, then hash (section 3.3). Recommended.
4. The first k reading from a copy of one stopped testnet node (section 4, step 2). Needs a short restart of one node.
5. Whether binary `Hash`/`Address` encoding (and D5-5 if ready) rides the same restart.

## 10. Era 4 restart (Fork 4, H-1, H-2)

Era 4 is a genesis restart like era 3: new chain ID (11569), new required capability bit, new genesis hash, and storage format 3 (H-2), so era-3 nodes, transactions and data directories are all refused. Nothing carries over.

**Before the build**
1. Settle k from the 24-hour 3-node run (section 4, step 3). If it changes, set `KCLUSTER_K` and update the README and section 0 in the same PR as the shadow reading.
2. Build one image from merged `main` (git archive of the commit, `docker build`), tagged `testnet15`.

**Genesis pin**
3. Run the image once on a throwaway data dir with mining off and no `--genesis-hash`, read `GENESIS HASH` from the log, and run it again to confirm the same hash.

**Ship and stage (nothing stops yet)**
4. `docker save | gzip`, copy to both hosts, `docker load`, and check that the image ID matches on both.
5. On each host, keep `docker-compose.yml` as `docker-compose.yml.testnet14-ban` and copy the current volume aside (it includes the node key). Stage the new compose file (image `testnet15`, new `--genesis-hash`) as `docker-compose.yml.testnet15`.

**Switch (both hosts in the same minute)**
6. `docker compose down -v`, move the staged compose file into place, `docker compose up -d`. The two eras can't peer, so neither node can run ahead on its own.

**Check (first 15 minutes)**
7. In the logs: genesis hash equals the pin, no panics, no `Chain stalled` errors, and no `UnexpectedStateRoot` refusals.
8. RPC: `eth_chainId` is `0x2d31`, heights rise on both nodes, and the tips stay within a few blocks of each other. Each node has 1 peer.
9. `/health` answers 200. The Healthchecks ping on node A keeps reporting up (it reads the newest block's timestamp, so it needs no change).

**After**
10. Rebuild and upload the explorer front end (it shows chain ID 11569).
11. A record PR: compose files under `deploy/public-testnet/` (image, `--genesis-hash`, header comment) and the README "What runs where" line.

**Rollback:** the `docker-compose.yml.testnet14-ban` file and the copied volume on each host bring back era 3 as it was.
