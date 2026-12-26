# IronDAG whitepaper

*Version 3.0, 26 December 2026. Describes the public testnet, era 4, chain ID 11569.*

IronDAG is a Layer 1 blockchain written in Rust. Only post-quantum signatures can move funds on it. Two proof-of-work streams mine blocks in parallel, GHOSTDAG puts those blocks into one order, and contracts run on an EVM.

This paper describes what the code does today and says so where something is planned. The exact rules, each with the code that enforces it and its test, are in the [consensus specification](SPEC.md). If this paper and the code disagree, the code is right and the paper has a bug: please [open an issue](https://github.com/RunTimeAdmin/IronDAG/issues).

> **Testnet only.** There is no mainnet and no $IDAG to buy, and testnet coins have no value. The software is alpha, one person maintains it, and nobody outside the project has audited it.

## 1. Why post-quantum signatures

Most blockchains authorize a payment with an elliptic-curve signature. A large enough quantum computer running Shor's algorithm could work out the private key from the public key, and on most chains the public key is published with an account's first payment. Nobody has built such a machine. When one might exist is a matter of estimates, but a chain that means to hold value for decades has to change its signatures before that day.

Changing later is awkward. Every holder has to move to a new key, and coins whose owners don't move stay exposed. The public testnet has accepted post-quantum signatures only since its first block, so it has no old accounts to migrate.

In August 2024 NIST published three standards that IronDAG uses: FIPS 203 (ML-KEM, for agreeing on keys), FIPS 204 (ML-DSA, for signatures) and FIPS 205 (SLH-DSA, signatures that rest on hash functions alone). No quantum attack is known that breaks them. That's a statement about public knowledge and no proof.

## 2. The DAG and its order

In a single chain, two blocks found at the same moment compete and one is thrown away. In a BlockDAG a block can name several parents, so both stay. IronDAG allows 1 to 10 parents per block.

The nodes still need one order for the transactions. IronDAG gets it from the GHOSTDAG k-cluster rule with k = 24:

- A block is **blue** if at most 24 blue blocks were mined alongside it, meaning neither came before the other. Beyond that it is **red**.
- A blue block earns its reward and adds its work to the chain. A red block's transactions still go through, but it earns nothing and adds no work. Mining a private pile of blocks in parallel doesn't pay.
- A node follows the tip with the most blue work behind it. Every header commits to that total, and every node recomputes it before accepting the block.

k = 24 came from a 24-hour run on three nodes in December 2026. On 26 December the public testnet held 372,905 blocks, 22 of them red. That is with two nodes and one operator, so it says little about a larger network.

A node refuses a branch switch that would undo more than 200 blocks. Below that depth a block is final for that node. It is a local rule: nodes that saw different branches first could disagree, and an operator would have to sort it out.

Each header also carries a digest of the state after its selected parent (balances, nonces, contract code, storage and receipts). A block with a wrong digest can't become part of the selected chain.

## 3. Mining

Two streams run side by side and name each other's blocks as parents. The project calls this BraidCore.

| | Stream A | Stream B |
|---|---|---|
| Hash | Blake3 | Argon2d, 64 MiB, one pass, one lane |
| Target | one block every 10 s | one block every 5 s |
| Reward | 50 IDAG | 25 IDAG |
| Weight in fork choice | 1 per hash | 1,000,000 per hash |

Stream A is a fast hash, so it favours specialised hardware. Stream B makes a miner hold 64 MiB for every hash. That helps ordinary computers, but GPUs can mine it and it is not ASIC-proof. The node itself mines both streams on the CPU.

The weight exists because one Argon2d hash costs far more to compute than one Blake3 hash. It was set from measurements on the kind of hardware an attacker would use; [STREAM_B_ARGON2D.md](docs/STREAM_B_ARGON2D.md) has the figures. Two streams are two ways to make blocks. They are not a second layer of security, and an attacker with most of the total work can still rewrite recent history, as on any proof-of-work chain.

Difficulty is a consensus rule. It follows from up to 61 recent blocks of the same stream in a block's own past, weighted toward the newest, so a miner can't pick it.

## 4. Cryptography

| Use | Algorithm |
|---|---|
| Transactions | ML-DSA-87 (the wallet's default), ML-DSA-65, SLH-DSA-SHA2-192s, or SQIsign level III (opt-in) |
| Block headers | ML-DSA-87 only |
| Node identity | ML-DSA-87 only |
| Key exchange between nodes | ML-KEM-1024 only, in TLS 1.3 |
| Encryption between nodes | AES-256-GCM only |
| Transaction and state hashes | Keccak-256 |

Consensus refuses ECDSA and Ed25519 signatures. Each kind of signature is made under its own label, so one made for a transaction can't be replayed as a block signature.

The cost is size:

| Scheme | Key and signature as stored | Status |
|---|---|---|
| ML-DSA-87 | 7,251 bytes | FIPS 204 |
| ML-DSA-65 | 5,293 bytes | FIPS 204 |
| SLH-DSA-SHA2-192s | 16,272 bytes | FIPS 205 |
| SQIsign level III | 435 bytes | NIST round 3 candidate |

SQIsign is small, but it isn't a standard yet and its security estimates are still being revised. The project's decision is to keep it off any mainnet until NIST has standardized it and a signing implementation runs in constant time. No rule in the code refuses it on another chain yet.

A few things stay exposed. Addresses are 20 bytes, as on Ethereum, which leaves less room against collisions than the signatures have. A contract that calls `ecrecover` trusts ECDSA and gets no quantum protection from the chain around it. The libraries behind these algorithms are new, and none has been audited for this project. The [threat model](docs/POST_QUANTUM_THREAT_MODEL.md) goes through each of these.

## 5. The network between nodes

Nodes talk over QUIC. A peer that offers a classical or hybrid key exchange is refused. After the TLS handshake each side signs a secret taken from that one session with its ML-DSA-87 node key, so somebody in the middle holding two sessions can't pass either proof along.

Blocks and transactions on a public chain are public, so the encryption isn't there to keep them secret. It stops anyone on the path from changing the traffic or reading which transactions a node passed on first.

To make it harder to surround a node, it takes at most 10 peers from one /16 range of IPv4 addresses. Peers that send bad proof of work or malformed data are penalised and then banned.

## 6. Transactions and fees

Every transaction names the chain ID and the sender's next nonce. A block holds at most 30,000,000 gas, 10,000 transactions and 4 MiB. With ML-DSA-87 the size limit is reached first.

The base fee works like Ethereum's EIP-1559. It moves by up to 12.5% per block of a stream and never drops below 1 gwei. The base-fee part of a charge is burned. Half of the rest goes to the miner and the other half is burned too.

A signature that costs more to check costs more gas. A plain transfer takes 21,000 gas with ML-DSA-65, 27,000 with ML-DSA-87, 75,000 with SLH-DSA and 811,000 with SQIsign.

The order of transactions inside a block is the miner's choice. The node takes the best-paying ones first and lets its operator choose how to order what it took. Nothing in consensus enforces either, so a miner can still front-run. The node also has methods that report on ordering, risk scores and fund tracing. They are experimental, and the risk and tracing ones aren't fed chain data.

## 7. Contracts

Contracts run on SputnikVM with Ethereum's Shanghai rules and precompiles 0x01 to 0x09. Solidity contracts can be deployed and called. What differs from Ethereum:

| | On IronDAG |
|---|---|
| Sending | A transaction needs a post-quantum signature, so MetaMask and other Ethereum wallets can read balances and blocks but can't send. The desktop wallet signs for all four schemes. |
| `BLOCKHASH` | Looks along the block's chain of selected parents. Numbers can skip there, and a skipped number returns zero. |
| `PREVRANDAO` | Derived from the selected parent's hash. A miner can influence it, so don't use it as randomness. |
| `SELFDESTRUCT` | Follows the later EIP-6780 rule and only removes a contract created in the same transaction. |
| JSON-RPC | 69 methods: 19 `eth_*`, 2 `net_*` and 48 `irondag_*`. `eth_getLogs`, filters and WebSocket are missing. |

Transactions in a block run one after another. Their signatures are checked in parallel.

## 8. Supply

New coins come only from block rewards. The testnet had no premine: its genesis block holds no allocations.

The planned cap is 2,500,000,000 IDAG, genesis allocations included, with the reward halving about every 4 years. Both arrive with Fork 7, which is written and tested but has no start height. **Until then the public testnet enforces no cap**, and its rewards halve every 12,614,400 block numbers, about 1.6 years at today's pace.

The exact rules are RWD-1 to RWD-5 in [SPEC.md](SPEC.md).

## 9. Throughput

A block of 4 MiB fits about 560 ML-DSA-87 transfers, and the two streams together aim for 0.3 blocks a second. That puts the ceiling near 170 transfers a second.

Measured on the two-node testnet in December 2026, the best 30 seconds reached 132 a second and the longest sustained stretch held about 63. Both nodes ran on small cloud servers, one of them throttled by its provider during every run. [LOAD_TEST.md](docs/testnet/LOAD_TEST.md) has every run, including the ones that went wrong.

From Fork 7 on, public keys stop counting toward the 4 MiB limit, so more transfers fit in a block.

## 10. How the rules change

The testnet restarted from genesis for its first forks. Since era 4 began on 12 December 2026 there are no planned resets, and new rules start at a block number announced ahead of time.

| Fork | Starts at block | What it changes |
|---|---|---|
| Fork 5 | 525,000, about 5 January 2027 | Difficulty recovers faster when a stream goes quiet; a merged block has to declare the right state to be paid; unused signature fields are refused |
| Fork 6 | 1,000,000, about 27 January 2027 | The miner signs the block hash itself; a transaction has to declare the gas for all its data; value sent to a contract runs its code |
| Fork 7 | not set | Supply cap, 4-year halvings, public keys left out of the size limit |

The dates are estimates from the block rate on 26 December. A node that isn't updated by then stops following the chain. The [testnet policy](docs/testnet/POLICY.md) says what happens if a reset can't be avoided.

## 11. What isn't done

The public testnet is two nodes run by one person, with no outside miners yet, so nothing here shows how the chain behaves with many independent ones. It hasn't been audited either, and an outside audit of consensus and the cryptography has to come before any mainnet. No mainnet date is set.

The node serves no state proofs. A wallet or explorer has to trust the node it asks, because there is no light client to check the answer. Nodes also keep the full history, and nobody has worked out yet what that costs over years.

Sharding, the privacy layer, Verkle proofs, gas sponsorship and Stream C appeared in earlier versions of this paper. All of it has been removed from the code.

## 12. Try it

- Watch the chain on the [block explorer](https://explorer.irondag.io) and its [status page](https://explorer.irondag.io/status).
- Run a node with the [getting started guide](wiki/Getting-Started.md). There is no faucet, so you get testnet coins by mining.
- Get the desktop wallet from the [releases page](https://github.com/RunTimeAdmin/IronDAG/releases).
- Try to break it. The [adversarial testnet program](docs/testnet/ADVERSARIAL.md) lists the attacks we most want tested and credits what you find. It pays no money.
- Report security problems [privately on GitHub](https://github.com/RunTimeAdmin/IronDAG/security/advisories/new).

The source is public under the [Business Source License 1.1](LICENSE) and turns into Apache 2.0 on 1 April 2030 or earlier. Most of the code and documentation was written with an AI coding assistant under the maintainer's direction, as the [README](README.md) explains.
