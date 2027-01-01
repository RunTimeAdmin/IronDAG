# Claims and evidence

This page lists the main things IronDAG's public pages say about it, what backs each one and what the evidence doesn't show. Consensus rules aren't repeated here. The [consensus specification](../SPEC.md) already names the code and the tests for every rule, and IDs such as P2P-1 below point to it.

Figures were checked on 1 January 2027. If you find a public claim that neither page backs, please [open an issue](https://github.com/RunTimeAdmin/IronDAG/issues).

| Status | Meaning |
|---|---|
| In force | The public testnet runs it now |
| From block N | The rule is in the released node and starts at that block |
| No start block | Written and tested, and off on the public testnet until a release gives it a block number |
| Tested | Automated tests in this repository check it |
| Measured | It comes from a dated run, described in the linked page |
| Calculated | It follows from other figures and hasn't been reached in a run |
| Reasoned | A document argues it; no test could show it |
| Not done | There is nothing to show yet |

A test shows the result for the inputs it tries. None of this is a formal proof.

## Post-quantum security

| Claim | Status | Evidence | What it doesn't show |
|---|---|---|---|
| Transactions need a post-quantum signature; ECDSA and Ed25519 are refused | In force | TX-3, SIG-1 | Contracts can still call `ecrecover`, which trusts ECDSA |
| Every block after genesis carries an ML-DSA-87 signature | In force | HDR-4 | Until Fork 6 (block 1,000,000) the signature covers a list of header fields and not the block hash |
| Nodes agree on keys with ML-KEM-1024 only and encrypt with AES-256-GCM only | In force | P2P-1 | The tests check what is negotiated. ML-KEM itself comes from the `aws-lc-rs` library |
| The ML-DSA and SLH-DSA code follows FIPS 204 and FIPS 205 | Tested | [NIST's own test cases](../irondag-blockchain/tests/vectors/nist-acvp/README.md) for key generation, signing and verification | Nothing about timing leaks. SQIsign isn't a NIST standard; it is checked against [10 cases](../irondag-blockchain/src/pqc/testdata/sqisign_lvl3_kat.rsp) from its reference code |
| It resists a quantum computer as far as public knowledge goes | Reasoned | [Threat model](POST_QUANTUM_THREAT_MODEL.md) | No deployed system can prove this. Addresses are 20 bytes, which leaves less room against collisions than the signatures have |

## Speed

| Claim | Status | Evidence | What it doesn't show |
|---|---|---|---|
| About 170 ML-DSA-87 transfers a second at most | Calculated | About 560 transfers fit a 4 MiB block, and the two streams aim for 0.3 blocks a second ([load tests](testnet/LOAD_TEST.md#the-ceiling)) | No run has reached it |
| 132 transfers a second over the best 30 seconds | Measured | [Load test](testnet/LOAD_TEST.md) run 5, December 2026 | Two nodes under one operator, one of them slowed by its hosting provider |
| About 63 transfers a second over 14 minutes | Measured | [Load test](testnet/LOAD_TEST.md) run 8, 15 December 2026 | Close to one miner's rate, since the other node got almost no transfers. The run was stopped early when node B ran short of memory |

## Mining

| Claim | Status | Evidence | What it doesn't show |
|---|---|---|---|
| Stream B needs 64 MiB of memory for each hash | In force | POW-2 | |
| A GPU gains far less on Stream B than on Stream A | Measured | An RTX 3060 did 1,520 Stream B hashes a second, about 9.8 per joule against 3.7 for a server CPU core. On Blake3 a GPU gains more than 20 times per joule ([Stream B](STREAM_B_ARGON2D.md#cost-per-hash)) | One card, with a miner written for the measurement. That card's memory would allow about 2,700 a second. The Blake3 GPU figures come from a public table |

## Contracts

| Claim | Status | Evidence | What it doesn't show |
|---|---|---|---|
| Contracts run under Ethereum's Shanghai rules | Tested | 18,035 of 18,294 Ethereum state test cases pass. Of the 259 that fail, 239 follow the later EIP-6780 rule on purpose; the [other 20 are listed](EVM_STATE_TESTS.md#remaining-failures-not-changed), 2 of them not diagnosed. CI fails if any other case starts to fail | IronDAG's own fees, signatures and transaction rules aren't part of those tests, and 1,783 cases that don't apply to it are skipped |

## Supply

| Claim | Status | Evidence | What it doesn't show |
|---|---|---|---|
| The testnet had no premine | In force | GEN-3. The genesis hash commits to an empty list of allocations | Nothing about a mainnet, which doesn't exist |
| Supply is capped at 2,500,000,000 IDAG, with a halving about every 4 years | No start block | RWD-1, RWD-5 (Fork 7) | Until Fork 7 the testnet enforces no cap, and halvings come about every 1.6 years |

## Software and testnet

| Claim | Status | Evidence | What it doesn't show |
|---|---|---|---|
| Anyone can rebuild the released Linux node and get the same file | Tested | A workflow builds it twice on different systems and compares ([how to check](../REPRODUCIBLE_BUILDS.md)) | The Windows and macOS files aren't reproducible; they have checksums and signed provenance |
| Code that reads bytes from other nodes is fuzzed | Tested | [Five fuzz targets](FUZZING.md), 5 minutes each every night | Short runs find shallow bugs first |
| New rules start at an announced block number, without a reset | From block 525,000 | VER-3. Fork 6 follows at block 1,000,000 | Fork 5 is the first to start this way on the public testnet |
| The testnet has run without a reset since 12 December 2026 | In force | The [status page](https://explorer.irondag.io/status) and the [testnet policy](testnet/POLICY.md) | Two nodes run by one person, so nothing about how it behaves with many independent miners |

## Not done

| | Where it stands |
|---|---|
| Outside security audit | None. One of consensus and the cryptography has to come before any mainnet |
| Formal proof of any rule | None |
| Outside node operators | None yet. The [adversarial testnet program](testnet/ADVERSARIAL.md) is open to them |
| State proofs for light clients | None. A wallet or explorer trusts the node it asks |
| Mainnet | None, and no date is set |

## Changing this page

A claim moves to a stronger status only when the evidence that status names exists and is linked. When a public figure changes, change it here in the same pull request.
