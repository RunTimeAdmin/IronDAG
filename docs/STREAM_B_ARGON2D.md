# Stream B proof of work: Argon2d at 64 MiB

Roadmap 2.2, Option A. Closes threat model item D7. A consensus change: it shipped with the Fork 2 genesis restart (testnet13, 2026-12-08) and is not compatible with blocks mined under B3MemHash.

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
| Password | the block's PoW preimage (`pow_preimage`: header fields plus the transactions commitment, `pow::transactions_commitment`, from Fork 3) |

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

Every Stream B hash runs on a fixed pool (PR 117): N workers, each with one preallocated 64 MiB buffer, N = min(cores, 1 GiB / 64 MiB). A node therefore never holds more than 1 GiB of Stream B memory, however many peers send blocks. The buffers are allocated at startup and held for the life of the process, whether or not the node mines (8 workers hold 512 MiB). `--stream-b-workers N` (1 to 16) sets N for a node that needs less, such as an RPC-only node; the startup log prints the size and the memory held. Gossip that finds the pool full is dropped without penalty, and cheap checks (parents, limits, difficulty floor, declared hash against target, PQ signature) run before any Argon2d call.

## Fork-choice weight

`STREAM_B_WORK_WEIGHT` in `src/consensus/order.rs` is the work one unit of Stream B difficulty adds, in Stream A units. It was 31,000, the B3MemHash cost on an honest CPU. It is now **1,000,000**.

### What the weight has to do

Fork choice adds up work from both streams. If one unit of work is cheaper to produce on one stream, an attacker mines that stream and outweighs honest work on the other for less than it cost. The weight is right when a unit of work costs an attacker the same on either stream:

weight = (cost of one Stream B hash) / (cost of one Stream A hash), each on the cheapest hardware an attacker can use.

### Cost per hash

Energy per hash. Hardware price is left out. One GPU mines either stream, so per device the ratio comes out close: an RTX 5090 does 7.5 GH/s on Blake3 and at most about 13,000 H/s on Argon2d, about 580,000.

| Hardware | Stream A: Blake3 | Stream B: Argon2d, 64 MiB, t=1, p=1 |
|----------|------------------|--------------------------------------|
| One server CPU core | 3.6 MH/s, about 0.4 MH/J | 33 H/s, about 3.7 H/J |
| GPU (RTX 5090) | 7.5 GH/s at 400 W, about 19 MH/J | at most about 13,000 H/s at 575 W, about 23 H/J (memory bandwidth limit) |
| GPU (RTX 3060) | 0.8 GH/s at 70 W, about 11 MH/J | **measured: 1,520 H/s at 155 W, about 9.8 H/J**; at most about 2,700 H/s (memory bandwidth limit) |
| ASIC (Antminer AL1) | 15.6 TH/s at 3,510 W, about 4.4 GH/J | none known |

Sources and method:

- **CPU, both streams:** measured on both testnet nodes (AMD EPYC 9354P, one core, release build of `examples/pow_ratio.rs`, 2026-12-08). Rounds 2 and 3 on each node gave a ratio of 105,000 to 115,000, about 30 ms per Argon2d hash. The first round on each was slower, probably while the buffers were first touched. Energy per core assumes the 280 W socket split over 32 cores, about 9 W.
- **GPU, Blake3:** WhatToMine's Alephium (Blake3) GPU table, https://whattomine.com/coins/349-alph-blake3/gpus, read 2026-12-08. An RTX 3060 is listed at 0.8 GH/s at 70 W, about 11 MH/J, so the 5090 figure is not an outlier.
- **ASIC, Blake3:** Bitmain Antminer AL1, https://minerstat.com/hardware/bitmain-antminer-al1, read 2026-12-08. IceRiver AL0 (400 GH/s at 100 W, about 4 GH/J) agrees. Both hash Alephium's header, blake3(blake3(header)). A Stream A hash is one Blake3 call over a preimage of a few hundred bytes, so the work per hash is within about 2x.
- **GPU, Argon2d, measured (roadmap 3.5):** RTX 3060 (12 GB, 28 SMs, 360 GB/s, driver 610.74), measured 2026-12-12 with `tools/argon2d-gpu-bench`. That tool is a plain OpenCL kernel written for this measurement: one 32-wide work-group per hash, the whole 64 MiB fill on the GPU, and the host doing only H0, the two seed blocks and the tag. Every hash of the first batch at each size matched the `argon2` crate the node uses, 588 in all. The rate grows with the number of hashes in flight until the card's memory is full:

  | Hashes in flight | H/s | Board power | H/J |
  |------------------|-----|-------------|-----|
  | 28 | 390 | 80 W | 4.9 |
  | 56 | 769 | 104 W | 7.4 |
  | 84 | 1,022 | 121 W | 8.5 |
  | 112 | 1,368 | 141 W | 9.7 |
  | 128 | 1,447 | 149 W | 9.7 |
  | 140 (8.75 GiB) | 1,523 | 155 W | 9.8 |

  Each size ran 30 seconds. Power is the `nvidia-smi` board reading, averaged over the run. At 140 hashes the kernel moves about 204 GB/s, 57% of the card's bandwidth, and the GPU was busy 93% of the time (the host prepares each batch while the GPU waits). A tuned miner could get closer to the bandwidth limit, about 2,700 H/s on this card, so the measured rate is a floor for what a GPU attacker gets and the bandwidth limit is the ceiling. Per joule the 3060 already beats a server CPU core (3.7 H/J) by about 2.6 times. Re-run: `cargo run --release --manifest-path tools/argon2d-gpu-bench/Cargo.toml -- 30 28 56 84 112 128 140`. It needs only the GPU driver's OpenCL, and each size needs 64 MiB of GPU memory per hash.
- **GPU, Argon2d, upper bound:** before the measurement, no GPU miner existed for these parameters. The 5090 figure is an upper bound: one hash writes 64 MiB and reads about 64 MiB of reference blocks, about 128 MiB of memory traffic, and an RTX 5090 moves about 1.8 TB/s. Measured GPU Argon2 rates are far lower: Specops (https://specopssoft.com/blog/does-argon2-mean-password-uncrackable/, 2026) got 490 Argon2id hashes per second from eight RTX 5090s with hashcat, against up to 730 from one AMD EPYC 9B14 with mdxfind. Their memory setting is not published.

### Weight under each attacker

| Attacker hardware | Stream B / Stream A cost |
|-------------------|--------------------------|
| CPU on both streams (the honest miner) | about 110,000 |
| GPU on both streams | about 830,000 (GPU at its bandwidth limit on Stream B) to 5,100,000 (CPU on Stream B); **measured on one RTX 3060: about 1.2 million** (11.4 MH/J on Blake3 against 9.8 H/J on Argon2d), or about 720,000 if a miner reached that card's bandwidth limit |
| Blake3 ASIC on Stream A | about 190 million to 1.2 billion |

**Chosen: GPUs on both streams, 1,000,000.** No ASIC can mine Stream A today: existing Blake3 ASICs hash Alephium's header format, so one for IronDAG would have to be built. The GPU range runs from 830,000 to 5.1 million; 1,000,000 sits near its low end, the case where Argon2d GPU miners reach the memory-bandwidth limit. The measurement on an RTX 3060 (roadmap 3.5) puts the same-card ratio at about 1.2 million with a first, untuned kernel and about 720,000 at that card's bandwidth limit. Both are within 2 times of 1,000,000, so the weight stays.

An earlier value, 22,000, divided the CPU ratio by 5 for an assumed GPU gain on Argon2d (4x to 6x). It left Stream A at CPU cost. Per joule, a GPU gains about 50x over a CPU core on Blake3 and at most about 6x on Argon2d, and a Blake3 ASIC about 10,000x. The weight therefore moved the wrong way: Stream B counted for too little, and an attacker with GPUs on Stream A could outweigh honest Stream B miners cheaply. That is the single-stream security `docs/D3C_FORK_CHOICE_REVIEW.md` set out to remove.

### When to check it again

- An ASIC appears that can mine Stream A. Move to the ASIC basis.
- A Blake3 or Argon2d hardware figure changes the ratio by more than 2x, for example a real Argon2d GPU miner at these parameters.
- The Stream B parameters change (see the upgrade path below).

Each of these is a consensus change and needs a scheduled fork.

### Consequence: most fork-choice work is Stream B (D-2)

Decision, 2026-12-09: keep 1,000,000 until a re-check trigger fires. Recorded for the 9 December roadmap check (D-2), which asked to write down why the weight stays or to change it at the next restart.

**What the weight does to the stream balance.** Per CPU core, Stream A adds about 3.6 million units of work a second (3.6 MH/s at weight 1) and Stream B about 33 million (33 H/s at weight 1,000,000). If honest miners give both streams equal cores, Stream B carries about 90% of fork-choice work. At the old weight, 22,000, it carried about 17%. So for fork choice IronDAG is now mostly an Argon2d chain. Stream A adds throughput and a second way to mine, but little security.

**Why that is acceptable.** The weight sets the work of each stream to what it costs an attacker. When it does, the cost of an attack is the honest network's total work priced at the attacker's cheapest rate, whichever stream that work came from. Moving honest work from one stream to the other does not change that cost. What the share does change is how much a mistake in the weight matters: with Stream B at about 90%, an error in the Argon2d cost estimate moves the security of the whole chain, and an error on the Blake3 side moves little.

**The options.**

| Weight | Stream B share (equal CPU cores) | Effect |
|--------|----------------------------------|--------|
| About 110,000 (honest CPU ratio) | About 50% | Looks balanced, but with GPUs an attacker buys Stream A work about 7 times cheaper than Stream B work (19 MH/J against 2.5 MH/J of weighted Stream B work), so it mines Stream A and outweighs honest Stream B miners. This is the weakness the 22,000 value had. |
| **1,000,000 (kept)** | About 90% | Equal attacker cost per unit of work with GPUs on both streams, at the low end of the GPU range. |
| 190 million or more (ASIC basis) | Over 99.9% | Right only once a Blake3 ASIC can mine IronDAG's preimage; Stream A would then add almost nothing to fork choice. |
| Stream A not counted | 100% | Same effect as the ASIC basis, simpler to explain, but a design change that drops Stream A's role in fork choice for good. |

**Caveats kept with the decision.**

- The cost model is energy only. Hardware and rental price are left out, and for a short attack on rented hardware they dominate.
- 1,000,000 assumes Argon2d GPU miners come close to the memory-bandwidth limit. Measured on an RTX 3060, a first, untuned kernel reached 57% of it and 9.8 H/J, 2.6 times a server CPU core's efficiency. That puts the same-card weight at about 1.2 million. GPU work on Stream A is then about 1.2 times cheaper for an attacker than the weight prices it, not the up to 5 times feared before the measurement. A miner at the bandwidth limit would bring the right weight down to about 720,000.
- The 90% share is derived, not measured. The measured share of blue work by stream comes from the 24-hour 3-node reading (roadmap brief 8, `docs/fork2-shadow/`).

**Monitored item: a Blake3 ASIC that can mine Stream A.** The ASIC basis is set aside only because existing Blake3 ASICs (Bitmain AL1, IceRiver AL0) hash Alephium's header, `blake3(blake3(header))`, not IronDAG's preimage. Nobody has checked whether their firmware or a new chip could take IronDAG's input. Check before mainnet and then every quarter: the Blake3 listings on minerstat and WhatToMine, Alephium miner firmware notes, and any IronDAG-specific miner announced. If one can, move to the ASIC basis at the next scheduled fork.

**Public wording.** "Two streams" describes how blocks are produced, not a second layer of security. The whitepaper's "51% Attacks: Mitigated (BraidCore)" (`IronDAG_WHITEPAPER.md`, under its "Out of date" note) overstates this and should go in the next whitepaper revision.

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
