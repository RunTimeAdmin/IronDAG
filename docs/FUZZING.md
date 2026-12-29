# Fuzzing (roadmap 3.1)

`irondag-blockchain/fuzz` holds cargo-fuzz (libFuzzer) targets for the code that reads bytes a peer chose. It is its own Cargo workspace, so the node build does not pull in libFuzzer.

| Target | What it feeds | What it checks |
|---|---|---|
| `network_message` | `TimestampedMessage` (every P2P message), the `GetBlocksAfter` locator decoder and the sync page with each public key once | Decoding, and encoding what decoded, never panics or runs away with memory |
| `block` | `Block` | Decoding, then `Blockchain::precheck_block` (the checks every peer block passes before it reaches the chain), block and transaction hashes |
| `transaction` | `Transaction` | Decoding, hashing and the signature check |
| `kcluster` | DAG recipes: each 4 bytes add a block with up to three parents among the last 64 and a stream and difficulty | GHOSTDAG k-cluster colouring never panics, and `classify` predicts what `insert` stores |
| `pq_signature` | A scheme byte, then a public key, signature and message hash at ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-192s or SQIsign level III sizes | Malformed keys and signatures are refused, never panic |

## Running

Needs cargo-fuzz and the nightly toolchain CI uses (a newer one may not compile every dependency):

```
rustup toolchain install nightly-2026-12-28 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
```

From `irondag-blockchain/fuzz`, write the starting corpus (real signed transactions, a mined and signed block, P2P messages, DAG recipes and one valid signature per scheme), then fuzz a target:

```
cargo run --release --bin seeds
cargo +nightly-2026-12-28 fuzz run block corpus/block -- -max_total_time=600 -rss_limit_mb=4096
```

On Windows, libFuzzer did not link with the MSVC 14.44 toolset the node builds with (its coverage symbols and the AddressSanitizer runtime are missing). Fuzz under WSL or Linux instead.

A Stream B block makes `precheck_block` recompute an Argon2d hash, which takes up to about a second under AddressSanitizer. Under WSL, libFuzzer's timer can also misfire after a clock jump ("working on the last Unit for -1 seconds"). Replay a reported timeout on its own before treating it as a bug.

A crash leaves its input in `artifacts/<target>/`. Replay it with `cargo +nightly-2026-12-28 fuzz run <target> <file>`. `corpus/`, `artifacts/` and `target/` are not committed.

CI runs every target for 5 minutes each night (the `Nightly Fuzz` job) and keeps any crash inputs as a build artifact.

## First run (10 December 2026)

Ten minutes per target on one core, WSL Ubuntu 24.04, AddressSanitizer, starting from the seed corpus. No crashes, panics or memory blow-ups.

| Target | Inputs run | Inputs per second | Coverage (edges) | Peak memory |
|---|---|---|---|---|
| `network_message` | 1,162,484 | 1,931 | 1,334 | 109 MB |
| `block` | 35,515 | 59 | 2,044 | 378 MB |
| `transaction` | 489,640 | 814 | 1,991 | 102 MB |
| `kcluster` | 17,386 | 28 | 1,033 | 494 MB |
| `pq_signature` | 144,854 | 241 | 1,410 | 418 MB |

One reported timeout in `block` was the WSL timer misfiring: the input replays in under 1.6 seconds under AddressSanitizer.

## Limits

- `block` rarely gets past the proof-of-work comparison, since a random hash almost never meets the difficulty floor. The seed block does meet it, so mutations of it reach the signature and transaction root checks.
- The targets check for panics, aborts and memory blow-ups, not for wrong answers. `kcluster` is the exception: it also compares `classify` with `insert`.
