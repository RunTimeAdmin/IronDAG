# Stream B proof of work: Argon2d at 64 MiB

Roadmap 2.2, Option A. Closes threat model item D7. A consensus change: it rides the Fork 2 genesis restart and is not compatible with blocks mined under B3MemHash.

## Decision

Stream B blocks are hashed with Argon2d (RFC 9106):

| Parameter | Value |
|-----------|-------|
| Variant | Argon2d |
| Version | 0x13 |
| Memory (m) | 65,536 KiB (64 MiB) |
| Passes (t) | 1 |
| Lanes (p) | 1 |
| Output | 32 bytes |
| Salt | `IronDAG Stream B PoW v1` |
| Password | the block's PoW preimage (`pow_preimage`: header fields plus the transactions root) |

The 32-byte output is the block's ID, exactly as the B3MemHash output was. Stream A stays on Blake3.

The constants live in `src/pow.rs` (`STREAM_B_MEMORY_KIB`, `STREAM_B_SALT`, `STREAM_B_PARAMS`). Changing any of them is a hard fork. `test_stream_b_hash_known_answer` pins one hash so an accidental change fails the build.

## Why B3MemHash had to go

B3MemHash filled a 256 KB buffer with chained Blake3 calls and mixed it in two sequential passes. Every read was the next chunk in order, so the whole function can be streamed with a few hundred bytes of state. The buffer was a scratchpad, not a constraint. Its cost was pure Blake3 compute, which GPUs run well and Blake3 ASICs already exist for. The 31,000 weight Stream B carried in fork choice was measured on an honest CPU running our own code, so a faster implementation or dedicated hardware could shrink the real cost far below it.

## Why Argon2d

- **It is memory-hard.** Each block reads an earlier block chosen from the data just written, so a miner has to keep the whole matrix. RFC 9106 section 7.2 puts the best known trade-off attack on Argon2d (ranking) at a 1.33x cut in the time-area product.
- **It is reviewed.** Password Hashing Competition winner, an RFC with test vectors, and many independent implementations. We use the RustCrypto `argon2` crate (0.5, no default features).
- **Argon2d, not Argon2i or Argon2id.** The data-dependent reads leak timing, which matters for secrets. A block header is public, so there is nothing to leak.
- **One pass.** RFC 9106 section 7.3: for Argon2d, a single pass gives the most attack cost for a fixed defender time.
- **One lane.** Lanes let one hash use several cores. Every node already hashes many nonces or blocks at once, one per worker, so a second lane adds scheduling cost and no attack cost.

Read distance, measured by `test_stream_b_reads_reach_across_the_buffer`: about 42% of reference reads land outside the newest eighth of the filled matrix and about 9% outside the newest half, matching what Argon2's index function predicts. A miner who keeps only the recent part of the matrix would have to recompute those blocks.

## Why 64 MiB

| Memory | Time per hash (t=1, p=1) |
|--------|---------------------------|
| 4 MiB | 6.8 ms |
| 16 MiB | 10.3 ms |
| 64 MiB | 43.7 ms |
| 256 MiB | 177.5 ms |

Release build, one thread, Intel i5-6600K, 2026-12-08. On the testnet nodes (AMD EPYC 9354P) 64 MiB takes about 30 ms.

4 MiB fits in the last-level cache of many server CPUs and in on-chip memory of a GPU or ASIC, so it would buy little. 256 MiB is closer to RFC 9106's mining suggestion but costs every node 177 ms and 256 MiB per Stream B block it checks, on hosts that also run the rest of the node. 64 MiB is well past any cache, keeps verification under 50 ms on desktop hardware, and lets an 8 GB machine run a hundred hashes at once.

Every Stream B hash runs on a fixed pool (PR 117): N workers, each with one preallocated 64 MiB buffer, N = min(cores, 1 GiB / 64 MiB). A node therefore never holds more than 1 GiB of Stream B memory, however many peers send blocks. Gossip that finds the pool full is dropped without penalty, and cheap checks (parents, limits, difficulty floor, declared hash against target, PQ signature) run before any Argon2d call.

## Fork-choice weight

`STREAM_B_WORK_WEIGHT` in `src/consensus/order.rs` is the work one unit of Stream B difficulty adds, in Stream A units. It was 31,000, the B3MemHash cost on an honest CPU. It is now **22,000**.

Measured on both testnet nodes (AMD EPYC 9354P, one core, release build of `examples/pow_ratio.rs`, 2026-12-08): about 30 ms per Argon2d hash and 3.6 million Blake3 hashes per second, a CPU ratio of 105,000 to 115,000 (rounds 2 and 3 on each node; the first round on each was slower, probably while the buffers were first touched). Call it 110,000.

There were two ways to turn that into a weight:

1. **Honest CPU ratio** (110,000). Simple and reproducible, but it describes the honest miner, not the attacker.
2. **Cheapest plausible attacker** (chosen). Divide the CPU ratio by the advantage the best known hardware has on Argon2d. Published GPU figures put that at 4x to 6x, not orders of magnitude, because the cost is DRAM bandwidth. Dividing by 5 gives 22,000.

A lower weight makes Stream B count for less in fork choice, so an attacker with fast Stream B hardware cannot outweigh honest Stream A work as cheaply. Argon2d narrows the gap between the honest and attacker numbers; it does not close it.

## What it does not do

- It is not ASIC-proof. A large enough prize justifies dedicated hardware with its own DRAM. It raises the cost floor and keeps CPUs competitive for longer.
- It is not GPU-proof. GPUs mine it, at a modest advantage over CPUs.
- It does not make mining fair. Botnets and cloud CPUs mine it too.
- Grover's speedup applies to any proof of work. That is a fairness question, not a break.

Public wording: "memory-hard (Argon2d, 64 MiB per hash), GPU-mineable, not ASIC-proof".

## Upgrade path

If dedicated hardware appears, or if node hardware grows:

1. Raise `STREAM_B_MEMORY_KIB` (256 MiB is the next step) and bump the salt to `IronDAG Stream B PoW v2`, so v1 and v2 hashes can never be confused.
2. Check the pool budget: at 256 MiB the 1 GiB budget gives 4 workers. Raise `STREAM_B_MEMORY_BUDGET` if nodes have the memory.
3. Remeasure the hash time, lower the CpuBackend batch size so a batch stays inside the timestamp window, and reset `STREAM_B_WORK_WEIGHT`.
4. Ship it as a scheduled fork: a new capability bit (never reuse one) and an activation height.

## Wire and peer changes

- `CAP_B3MEMHASH` (bit 1) is retired and never reused.
- `CAP_ARGON2D_POW` (bit 7) is required. A node without it is refused at the handshake, so a B3MemHash node cannot join an Argon2d network.
