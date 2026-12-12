# IronDAG post-quantum threat model and design

Status: draft for the testnet relaunch, 2026-12-02. Branch `security/critical-fixes`.

Goal: IronDAG should stay secure against an attacker with a large quantum computer, as far as current public knowledge allows. No deployed system can *prove* it is quantum-proof. What we can do is (1) rely only on primitives that have no known quantum attack better than Grover's quadratic speedup, (2) prefer the most conservative assumptions where the cost is acceptable, and (3) leave no classical-only path that an attacker can use instead.

The analysis follows the Four Question Framework (what are we working on, what can go wrong, what are we going to do about it, did we do a good job), applied by us to IronDAG. It uses STRIDE at each trust boundary.

## 1. What are we working on?

```
 Wallet (user keys)  --signed tx-->  RPC  -->  Mempool  -->  Miner  --block-->  Peers
        |                                         ^                              |
        |                                         +------- gossip (QUIC) --------+
        v
  Explorer / light clients  <--  state proofs (Verkle, placeholder)  <--  Node state (accounts, EVM)
```

Trust boundaries:

1. **Wallet to node.** The node must never hold user secrets.
2. **Node to node (P2P).** Peers are untrusted.
3. **Miner to validator.** Blocks are untrusted until fully validated.
4. **Node to light client.** Proofs must be sound against a quantum prover.

Cryptographic inventory after this branch:

| Use | Primitive | Hard problem | Quantum status |
|---|---|---|---|
| Transaction signatures (wallet default from era 4) | ML-DSA-87, FIPS 204 | Module-LWE / Module-SIS | No known quantum attack beyond generic speedups. NIST category 5, the CNSA 2.0 signature. |
| Transaction signatures | ML-DSA-65, FIPS 204 | Module-LWE / Module-SIS | As above, NIST category 3. Still accepted; the wallet default before era 4. |
| Transaction signatures (conservative) | SLH-DSA-SHA2-192s, FIPS 205 | Hash function security only | The most conservative choice known today. Category 3. |
| Transaction signatures (compact, opt-in, Fork 3) | SQIsign level III, NIST additional signatures round 3 | Supersingular isogenies (endomorphism ring problem) | No known quantum attack, but a young assumption and not a standard. SIDH, an easier isogeny problem, fell to a classical attack in 2022; SQIsign publishes no torsion images of its secret isogeny and was not affected. Wesolowski's 2026 classical attack (ePrint 2026/1486, about p^1/3 time and memory) lowered the estimates and the round-3 primes were enlarged for it; it costs Level I most, so IronDAG uses Level III (the team's estimate there is about 2^222 against a 2^207 target, still being revised). Category 3. 435 bytes of key and signature instead of about 5 KB. |
| Block header signatures | ML-DSA-87 only (miner key) | Module-LWE / Module-SIS | Category 5 |
| Transaction and block hashes | Keccak-256 | Preimage and collision | Grover gives about 2^128 preimage. Collision stays around 2^85 or more. |
| Proof of work | Blake3, Argon2d | Preimage search | Grover gives quadratic mining speedup: a fairness issue, not a break |
| Addresses | 160-bit Keccak suffix | Collision | See T7 |
| P2P key exchange | X25519MLKEM768 hybrid (X25519 plus ML-KEM-768, FIPS 203), QUIC/TLS 1.3 via `aws-lc-rs` | Module-LWE, with X25519 as a second layer | The only accepted group: no downgrade, no plaintext fallback. Covers all P2P streams (D5-3). Holds as long as either X25519 or ML-KEM-768 holds. |
| P2P node identity | ML-DSA-87 only, over the TLS exporter secret | Module-LWE/SIS | Each connection is authenticated (D5-2). The exporter secret comes from the hybrid key exchange, so the binding also holds against quantum attackers (D5-3). |
| Verkle proofs (`enable_verkle`, off) | Placeholder: 32-byte stand-ins, no cryptography | None | Nothing is proved, so there is nothing to break. The pairing-based KZG code was removed in network era 4 |

## 2. What can go wrong?

Ranked by worst outcome.

| # | Threat (STRIDE) | Where | Inherent or accidental |
|---|---|---|---|
| T1 | **Spoofing:** forge any account's transaction by breaking ECDSA/Ed25519 with Shor | Tx authorization | Accidental (design choice) |
| T2 | **Spoofing:** forge a transaction because the PQ key was not tied to `from` | Tx authorization | Accidental (bug) |
| T3 | **Elevation:** skip signature checks entirely (multisig flag, mempool, faucet mint) | Validation | Accidental (bug) |
| T4 | **Tampering:** inject blocks with no real work or no accountable signer | Miner to validator | Accidental |
| T5 | **Spoofing/MITM on P2P:** unauthenticated TLS and key exchange let an active attacker sit between peers (eclipse, censorship) | Node to node | Accidental |
| T6 | **Tampering with proofs:** forge Verkle or Groth16 proofs with Shor, or classically from the fixed KZG seed / logged Groth16 seed | Node to light client | Accidental |
| T7 | **Spoofing via address collision:** two keys mapping to one 160-bit address (about 2^80 classical, about 2^53 to 2^64 with quantum collision search, attacker must control both keys) | Address scheme | Inherent to EVM 20-byte addresses |
| T8 | **Implementation flaws in PQ libraries:** side channels, malformed-input bugs. `slh-dsa` is a release candidate and `ml-dsa` is new; ML-KEM-768 now comes from `aws-lc-rs`; none is audited | Crypto dependencies | Inherent to new crypto |
| T9 | **Funds locked at relaunch:** genesis allocations or user balances on classical addresses can never be spent under PQ-only rules | Genesis, wallets | Accidental (migration) |
| T10 | **Replay across networks** of a signature made for another IronDAG chain | Tx authorization | Accidental |
| T11 | **Contracts that verify ECDSA in Solidity** keep a classical trust root inside a PQ chain | EVM | Inherent to EVM compatibility |
| T12 | **Tampering:** SQIsign signatures are malleable (not strongly unforgeable), so a relayer can turn a valid signature into another valid one and make two blocks with the same transaction hash but different bytes | Tx authorization, block identity | Inherent to the scheme |
| T13 | **Denial of service:** a SQIsign check costs about 80 times an ML-DSA-65 one (12 to 14 ms on one core), so cheap transactions or gossip floods could buy expensive validation | Validation, mempool | Inherent to the scheme |

## 3. What are we going to do about it?

### Done on this branch

| Threat | Decision | Change |
|---|---|---|
| T1 | **Fix** | Consensus accepts only ML-DSA-65, ML-DSA-87 (from era 4), SLH-DSA or (from Fork 3) SQIsign level III transaction signatures (`Transaction::verify_signature_for_consensus`, `Blockchain::allow_classical_signatures` defaults to false). ECDSA/Ed25519 verification code remains for tests and tooling only, and the switch that allows it (`set_allow_classical_signatures`) is compiled only into test builds. |
| T2 | **Fix** | The PQ public key must derive to `from` (`PqSignature::signer_address`). Regression test `test_pq_signature_not_bound_to_sender_is_rejected`. |
| T3 | **Fix** | Multisig transactions are refused at the mempool and in blocks: the Ed25519 multisig path was never wired to a wallet registry and is removed until a post-quantum design lands. Every transaction entering the mempool (RPC or gossip) goes through the same stateless check as block validation. Faucet minting is disabled, and the node has no RPC that generates, stores, exports, imports or signs with account keys. Gas sponsorship was removed in network era 4. |
| T4 | **Mitigate** | Peer blocks must meet their declared difficulty on every path. Stream C blocks (no proof of work) are rejected on the peer and local paths alike, and the node no longer mines them, so its state never holds blocks its peers refuse. Foreign genesis blocks are rejected. A peer block's number may be at most 50 above its highest known parent (numbers come from each miner's counter, so siblings can share one and a block can sit below a parent; they do not order blocks). Every non-genesis block must carry a valid ML-DSA-87 header signature (ML-DSA-65 until era 4) whose key hashes to the header's `miner_key_hash`, which the proof-of-work hash and the signed header both cover, so a relayer cannot re-sign a block with its own key; any other scheme is rejected by name, so a scheme added for transactions never reaches headers by accident. Difficulty is set by consensus (D1): a peer block must declare exactly the difficulty its ancestry requires. Tips, ordering and finality rank by cumulative work (D8, first step). State follows the best tip by that fork choice and switches branch by undoing and re-executing, up to 200 blocks deep (D3b-3). |
| T8 | **Mitigate** | ML-DSA-65 moved from `pqcrypto-mldsa` (unmaintained PQClean C; its AVX2 backend accepted non-conforming signatures, RUSTSEC-2026-0586, a consensus-split risk) to RustCrypto `ml-dsa`, the same pinned version the wallet uses. Its signature decoding rejects malformed hints, and a test covers that. Node ML-DSA secret keys are now the 32-byte FIPS 204 seed. Both signature crates pass NIST's ACVP vectors for ML-DSA-65 and SLH-DSA-SHA2-192s (key generation, signing and verification; `src/pqc/nist_acvp.rs`). That checks the outputs against the standard, not side channels. **Open:** an external audit of the PQ crates. |
| T6 | **Fix (era 4)** | The privacy layer, its Groth16 proofs and the pairing-based KZG code are removed. Verkle proofs are placeholders that check nothing, and `irondag_verifyStateProof` is off. **Open:** real state proofs need a hash-based design (D6). |
| T8 | **Accept, contain** | Exact version pin for `slh-dsa = "=0.2.0-rc.5"`. SLH-DSA uses per-purpose FIPS 205 context strings (see the I-1 row) and hedged signing. Secret keys are zeroized on drop. Size checks run before parsing. Plan an external audit before mainnet. |
| T10 | **Fix** | Every non-system transaction must carry this chain's ID. The transaction hash (v2, SEC-05) starts with the domain tag `IronDAG-tx` and a version byte, puts the chain ID first, and frames every field (data length, a flag byte for optional fields), so a signature commits to exactly one transaction. Test vectors from an independent reference are in `blockchain/testdata/tx_hash_v2_vectors.json`. |
| T10 | **Fix (I-1)** | Every ML-DSA and SLH-DSA signature is made under the FIPS 204 / FIPS 205 context string for its purpose: `IronDAG-tx-v1` (transactions), `IronDAG-block-v1` (block headers), `IronDAG-peer-v1` (P2P auth) and `IronDAG-genesis-v1` (genesis allocations) (`pqc::SignaturePurpose`). A signature made for one purpose, or with the empty context, never verifies for another (`test_signature_verifies_only_for_its_purpose`). The hashes were already domain-tagged; the contexts add a second, independent separation. Consensus change: ships with a genesis restart. |
| T5 | **Mitigate (D5-1 to D5-5)** | Every node has a persistent ML-DSA-87 identity key (`node_pq_key`, a 32-byte seed; ML-DSA-65 until era 4, so the same seed gives a new node ID); its node ID is the Keccak-256 of the public key. Every connection starts with an auth stream: each side signs a hash of a secret exported from this TLS session and its role, and nothing else is accepted until both proofs verify. A man in the middle holds two sessions with two different secrets, so it cannot pass. The TLS key exchange is the hybrid X25519MLKEM768 (D5-3), so the exporter secret, and with it the identity binding, also holds against a quantum attacker. The ALPN is now `irondag/6` (bumped for Fork 1, for D5-5, then for ML-DSA-87 node keys and headers), so nodes without this fail the TLS handshake. Peers can be pinned to their node ID (D5-4). |
| SLH-DSA | **Fix** | Replaced pre-standard SPHINCS+ round 3.1 (`pqcrypto-sphincsplus`, never compiled in) with FIPS 205 SLH-DSA-SHA2-192s (`slh-dsa`, always compiled in). Corrected the ML-DSA-65 signature size. |
| T12 | **Fix (Fork 3)** | Transaction hashes still leave signatures out, so identifiers do not change. The proof of work now commits to every transaction's witness (signatures, public keys and multisig data, `Transaction::witness_hash`) through `pow::transactions_commitment`, the hash of the transaction root and a witness root. Rewriting a signature breaks the block's work (`test_rewritten_signature_breaks_the_block_hash`). The known second encoding (bit 7 of byte 203 at level III) is pinned in a test, so a crate upgrade that changes it shows up. |
| T13 | **Mitigate (Fork 3)** | Verification gas per scheme, priced at 60 gas per microsecond of measured verification: ML-DSA-65 10,000 (inside the 21,000 base), ML-DSA-87 16,000 (era 4), SLH-DSA-SHA2-192s 64,000, SQIsign level III 800,000. A transaction pays the amount above the base on top of what it uses, must declare it (checked before any signature math), and `MAX_BLOCK_GAS` therefore caps a block's signature work at about half a second of one core. Gossiped transactions with a surcharge spend a per-IP budget (about ten SQIsign checks a second, fifty at most at once) before they are checked; over budget they are dropped without a penalty. |
| T8 | **Accept, contain (SQIsign)** | `sqisign-rs` and `sqisign-verify` pinned at `=0.6.1`, pure Rust, not audited and not constant time in signing; key generation and signing run only in wallets. Decoders are strict (fixed length, canonical field elements) and run before any isogeny work. SQIsign is opt-in and never used for block headers or peer authentication. Signing leaks the key through timing or power if an attacker can measure it (ePrint 2023/807), which is why only wallets sign. **Decision (2026-12-11): SQIsign is testnet only.** A mainnet launches without `SqiSign3`, and consensus there refuses it, until NIST has standardized SQIsign and a constant-time signing implementation exists. The combination is the reason: a round-3 candidate whose concrete security is still moving, signed on wallet machines, with a known signing-side leak. A value-bearing account type must not rest on that. `SqiSign3` is fixed to specification v3.0 (1 Sep 2026): if a later round changes the parameters or encodings, that becomes a new account type, and `SqiSign3` keeps verifying with the v3.0 code for the accounts that already exist. |
| ML-KEM | **Fix** | The separate ML-KEM layer (`kyber` feature) was replaced by the hybrid X25519MLKEM768 TLS key exchange in D5-3, so every build has ML-KEM-768 inside P2P TLS. |

### Design work before the relaunch (not done here)

**D0. PQ wallet. Done in the desktop wallet.**
- The wallet key is a 32-byte seed: ML-DSA-87 by default from era 4 (ML-DSA-65 before, and still accepted), SLH-DSA-SHA2-192s as the "hash-based" option. A SQIsign level III key ("compact", experimental) is kept as its 417-byte reference secret key instead, because SQIsign specifies no key derivation from a seed and the crate could draw randomness in another order after an upgrade; loading one signs and verifies a test message first. It is stored with the same Argon2id + AES-256-GCM scheme in keystore format version 2.
- Transactions carry the chain ID and are signed with hedged randomness.
- Legacy Ed25519 keystores are refused rather than reinterpreted, and saving a new keystore backs up the old file.
- Key export requires the keystore password.
- A test checks that wallet-signed transactions pass the node's own consensus and mempool checks.
- Still open: a CLI signer, and amounts above about 18.4 IDAG per transaction. The node's JSON-RPC parses numbers as at most u64; it needs a string or hex encoding for u128.

**D0b. Genesis allocations must be PQ addresses. Done.** Each allocation lists the owner's ML-DSA-65, ML-DSA-87 or SLH-DSA public key and its signature over (chain ID, address, balance). The node refuses to start unless the key derives the address and the signature verifies (`GenesisAllocation::verify_pq_ownership`; the `genesis_alloc` tool signs an entry from a wallet seed). The default genesis no longer funds the address of private key 1. A genesis file that fails to parse is an error instead of a silent fallback to defaults, and its `chain_id` must match the node's. The genesis header's `state_root` commits to the allocations, so nodes with different allocations get different genesis hashes and do not peer.

**D1. Deterministic difficulty (DAA). Done.**
- `difficulty` is the expected number of hashes; a hash is valid when it is at most (2^256 - 1) / difficulty. The 21-bit leading-zero cap is gone, and work per block equals its difficulty.
- Required difficulty is an LWMA over the 61 most recent same-stream blocks in the block's past (`Blockchain::expected_difficulty`, `pow::lwma_next_difficulty`). The past is walked newest first by (timestamp, hash), so parent order and omitted same-stream parents do not change it. Solve times are clamped to 1 to 6 times the target, and difficulty never falls below the stream's initial value.
- Peer blocks are rejected unless `header.difficulty` equals the required value. Miners compute the same value instead of adjusting their own.
- A peer block is validated only when all its parents are known; otherwise it waits as an orphan. If its ancestry still cannot be walked, it is rejected, never accepted on its proof of work alone. (Until this was fixed, a block listing one known parent next to an unknown one skipped this rule and median time past.) Timestamps must also not precede the median time past of the block's ancestors (D8). A miner can still build on old parents to reach an old, lower difficulty; fork choice by cumulative work (D8) makes such a branch lose, and D3b is needed for that to change state.

**D2. On-chain coinbase. Done.**
- Every node, while executing a block, pays `get_block_reward(height, stream)` plus the coinbase share of fees to the header's `coinbase` address (`Blockchain::credit_coinbase`). The miner's local `set_balance` credit is gone, so balances no longer differ between the node that mined a block and its peers.
- Fees come only from what the payer is charged, at most `tx.fee`: gas used times the effective gas price (`mining::effective_gas_price`; roadmap 1.7). The base-fee part (base fee per gas times gas used, capped at the charge) is burned and the rest is split 50/50 between burning and the coinbase (`mining::split_transaction_fee`). The old tip was computed from `max_*` fields and minted coins nobody paid.
- Block gas limit (SEC-01, done): the transactions of one block may declare at most `MAX_BLOCK_GAS` (30M) together, checked before any transaction is verified or run (`check_block_transactions`), so a miner can no longer make every node execute unbounded work. Miners leave transactions that do not fit in their pool for a later block. The EVM's `GASLIMIT` now returns the block limit instead of the transaction's.
- Base fee and fee floor (SEC-01, done): `base_fee_per_gas` is fixed by the block's past like the difficulty (`Blockchain::expected_base_fee`): EIP-1559 over the newest same-stream block found by the same walk, using that block's declared gas against a target of half `MAX_BLOCK_GAS`, at most 12.5% up or down per block, never below `MIN_BASE_FEE_PER_GAS` (1 gwei). Peer blocks declaring another value are refused (`UnexpectedBaseFee`). Every transaction in a non-genesis block must pay `tx.fee >= base_fee × gas_limit` (`covers_base_fee`), so declared gas is now priced; filling a block costs at least 0.03 IDAG. The mempool refuses fees below 1 gwei times gas limit, and miners leave transactions that do not cover the current base fee in the pool.
- Changed from the original plan (pay the address of `miner_pq_pubkey`): nodes regenerate their ML-DSA block-signing key on every start, and neither the proof-of-work hash nor the signed header covered that key, so a relayer could swap it. The header now carries an explicit `coinbase`, set from `--miner-address` and covered by both the proof-of-work hash and the signed header, together with `base_fee_per_gas`, which sets the fee split. Rewards can go to a cold wallet address while the node key only signs blocks.
- Since closed: the header now commits to `miner_key_hash`, the Keccak-256 of the miner's ML-DSA public key (ML-DSA-87 from era 4), in both the proof-of-work hash and the signed header, so a relayer can no longer re-sign a block with another key. The header no longer carries its own copy of the 1,952-byte key; the signature already holds it.

**D3. Deterministic execution in DAG order, applied atomically. D3a, D3b and D3c done.**

D3a, atomic blocks (done):
- A block executes against an overlay (`blockchain::overlay::BlockOverlay`) that buffers balances, nonces, contract code and storage, receipts, burned fees and double-spend entries. Every read checks the overlay first. The EVM reads and writes the same overlay (`evm::BlockState`) and no longer commits to sled on its own, so a transfer and a contract call in one block see each other's balances, nonces, code and storage.
- The overlay is committed only when every transaction and the coinbase credit succeed. State, receipts, the undo record and the block go to sled in one batch; the in-memory caches are updated after it. A rejected block leaves nothing on disk or in memory, so "a rejected block leaves earlier transactions applied" is closed.
- Every committed block has an undo record (`BlockUndo`, key prefix `0x0D` plus the block hash) with the value before and after for each key it wrote. `Blockchain::undo_block` reverts a block from its record, newest block first, and removes its receipts. Today it runs only in tests and when GhostDAG rejects a block whose state was already committed.
- An EVM revert, or an execution error such as out of gas, is a failed receipt: the sender pays `tx.fee`, the nonce advances, the call's state is dropped and the block stays valid. A fault in the VM itself, or a call to an address with no code, still rejects the block.
- A block rejected because of one transaction returns `BlockchainError::TransactionFailed` naming it. Since D3b-1 this happens only for a transaction that is invalid on its own; one that fails against the state is skipped. The miner drops that transaction and returns the others to the pool the stream mines from, so "one failing tx halts a stream" is closed. Blocks the miner discards before execution (a block number that does not follow its parents, a failed proof-of-work check) and future-nonce transactions that become executable go to the same place. Before, all of these went to a legacy pool that no stream reads, and were never mined. Until D3b-1, each transaction that could not pay cost one rejected block, since the pool does not check balances on admission; it is now skipped and takes only block space.
- The node that mined a block and a peer that received it run the same function (`Blockchain::execute_and_store_block`). Contract calls see the number and timestamp of the block they are in.

Known limits of D3a:
- GhostDAG persists its parent/child index after the batch. A crash in between leaves the block stored with its state applied but without those index entries.
- Undo records are never pruned. Chains without a database keep no undo records.
- Each block commit is one sled batch, and sled writes its log buffer to disk around every batch (a full file flush on Windows, a range sync on Linux). On the Windows development machine that is about 0.1 s per block, which matters when syncing a long chain. Before D3a only contract transactions paid this. Accepted for now. A later option is to commit several blocks in one batch during sync.

D3b-1, skip transactions that do not apply (done):
- Problem: transactions are broadcast to every miner, so sibling blocks often carry the same transaction. Each node executes blocks as they arrive and rejected the second sibling whole (double-spend map or nonce check), then every descendant of it. Two nodes could keep opposite siblings and never converge.
- A regular transaction that fails against the state (nonce not the sender's next, balance too low, an EVM error) is now skipped: it runs in a layer of its own inside the block overlay, which is dropped, so it changes nothing, pays no fee, gets no receipt and is not indexed. The block stays valid and the coinbase is paid only for applied transactions. A transaction invalid on its own (signature, chain ID, bounds, time lock), and any multisig transaction that fails, still makes the block invalid.
- The double-spend map and the replay window are gone. Both were built in arrival order and empty after a restart, so they differed between nodes. The exact-nonce rule already lets each (sender, nonce) apply once, and the transaction hash commits to the chain ID.
- Every committed block is appended to an applied-block log (key prefix `0x0E`, sequence number to block hash) in the same batch as its state. `undo_block` refuses any block but the last entry, so "newest first" is now checked, not only implied by the stored values. The undo record lists only applied transactions, so undoing a block that skipped a copy of a transaction leaves the receipt of the block that applied it.
- The miner keeps a block whose transactions were partly skipped. A skipped transaction that ran before an earlier nonce of its sender (blocks are filled by fee, so nonce 1 can precede nonce 0) goes to the future-nonce queue and is mined once the earlier nonce applies. Other skipped transactions (copies of applied ones, or ones that failed at their turn) are dropped.
- Until D3b-3, siblings carrying different transactions with the same (sender, nonce) applied whichever arrived first, and fees went to that block's coinbase.

D3b-2, canonical order (done):
- `consensus::order::CanonicalDag` computes, from block headers alone (parents, difficulty, timestamp), the order every node holding the same blocks agrees on, whatever order they arrived in.
- Work and score use GhostDAG's formulas (D8). A block's selected parent is its parent ranked first by fork choice (most work, then highest score, then oldest timestamp, then lowest hash). The order of a block is its selected parent's order, then its merge set (its past minus the selected parent's past) sorted by work then hash, then the block. A child always has more work than its parents, so that sort puts parents first.
- The order state will follow is that of the best tip. Extending the best tip only appends to it, and a side block that arrives late joins the merge set of a later block instead of reordering history. Parents outside the given blocks are ignored, as GhostDAG ignores parents outside its window.
- Tests check, on random DAGs, that the order is independent of arrival order, holds exactly the tip's past with parents first, only grows when the best tip is extended, and that work, score and best tip match GhostDAG.

D3b-3, execute in that order (done):
- State is the canonical order of the best tip. A node that holds the same blocks holds the same state, whatever order they arrived in.
- A block arriving is checked for what makes it invalid on its own (signatures, chain ID, bounds, time locks; multisig transactions are refused in blocks), then stored and added to the DAG. `CanonicalDag::transition` then says what to undo and apply. A block that extends the best tip is applied with any blocks it merges. A block on a losing branch is only stored, until a later block merges it. A block that makes another branch best undoes the applied blocks after the fork, newest first, and applies the new branch.
- A switch that would undo more than 200 applied blocks (`MAX_REORG_UNDO`) is refused: the block is not stored. This is a finality rule, so a node far ahead can refuse a branch a node further behind accepts.
- The applied order is kept in memory, mirrors the applied-block log, and is reloaded at startup with the transaction index rebuilt from the undo records. Chains without a database keep undo records in memory, so they can switch too.
- Transactions an undone block applied and the new branch did not are handed to the miner, which puts them back in its pool on its next block. The miner also puts back the transactions of its own block if that block lands on a losing branch.
- Undo now removes the block's transactions from the index and count. BLOCKHASH no longer uses a ring of applied blocks (roadmap 1.7): it reads the executing block's selected-parent chain from the DAG, so a switch leaves no trace in it.
- Each block is undone or applied atomically. If a transition fails part way (a storage error) the block is still accepted, since it is valid and stored, and the next block repairs state by comparing the applied order with the whole canonical order (`CanonicalDag::resync`). The same check runs at startup, so a crash between two blocks of a transition is repaired too.
- Red-block pruning deletes nothing any more: every stored block is part of the order, an applied one is needed at startup, and a red one can still be merged and executed. Deleting block bodies needs a design that keeps what the order needs.
- A database written before D3b-3 (blocks but no applied-block log) is refused at startup: re-executing it on top of its state would pay every block reward again. The node has to start from a fresh one (the testnet relaunch).
- Transactions an undone block applied are queued as it is undone, so an error cannot lose them; the queue keeps the newest 10,000, for nodes that do not mine.

D3b-4, node consistency (first part done):
- At startup, after the EVM is attached, `Blockchain::resume` brings state to the best tip: stored blocks can be ahead of the applied order after a stop between storing a block and applying it, and a transition can have been interrupted.
- A stored chain that cannot be loaded or brought up to date stops the node (`Node::start` refuses to run) instead of the old silent fallback to an empty in-memory chain. That includes a database written before D3b-3.
- `get_latest_block` returns the tip the state is applied to, not the last block stored, so RPC's "latest", its default parent for test blocks and the `eth_call` context follow the applied state. `latest_block_number` still reports the highest number seen; miners and sync use it as a height.

D3b-4, second part (done):
- Transactions a branch switch undid go back to the pool from a task every node runs (`Node::return_reorged_transactions`), through the pool's admission checks, whatever caused the switch. Before, only a mining node returned them, after its next block.
- `irondag_restoreSnapshot` is refused: it wrote a snapshot's balances and nonces into the live chain and added the snapshot's blocks on top, which gives state no other node has and breaks undoing those blocks. Nothing else writes the main chain's state outside a block, apart from genesis allocations and a debug-build-only test mode that says it bypasses consensus.

Still open:
D3b-5a, locator sync (done):
- Sync compares tips, not block numbers. A node asks a peer for its applied tip and that tip's cumulative work (`GetTip`); if it lacks the tip and the peer claims more work, it sends a locator, hashes along its own selected chain (ten newest, then every 2nd, 4th, 8th... back to the oldest), and pages through the peer's applied order after the newest block both selected chains share (`GetBlocksAfter`, `Blockchain::blocks_after`). That covers a new node catching up and a heavier branch at heights the node already holds, which number-based sync never fetched. Blocks are added through the normal checks, so a peer that overstates its work only wastes a request.
- Both requests are signed and v2 only. A locator has at most 64 hashes; a reply at most 500 blocks and fits the 5 MiB response limit.
- `blocks_after` walks the peer's selected chain back from its tip to the fork point on every page, which costs time proportional to that distance: a new node syncing a long chain makes the first pages slow.

D3b-5b, sync from every peer (done):
- One sync task (`Node::sync_with_peers`) replaces the per-peer catch-up loops, which ran only for saved and bootstrap peers. Every 2 s it syncs from the peers asked for, and every 16 s from every connected peer, inbound and discovered ones included; one sync per peer runs at a time, and a sync downloads only when the peer's tip claims more work. It still redials dialled peers whose connection dropped.
- A gossiped block (full or compact) whose parents this node lacks asks for a sync with its sender, besides the existing request for its direct parents, so the whole branch arrives instead of one level.
- A valid block refused only because the branch switch would be too deep returns its own error (`BlockchainError::ReorgRefused`), and the gossip handler does not penalise the sender for it. Three such blocks used to ban an honest peer on the other side of a deep fork.

D3b-5c, number-based sync removed (done):
- The `GetHeight` and `GetBlocks` sync requests, the server's number-sorted batch builder, the gossip `RequestBlocks` (sent on connect and after every `Blocks` reply) and its handler are gone, with the unused headers-first, TCP sync client and dedicated sync server code. Sync is locator-only and needs protocol version 2. A new outbound peer, and a `Blocks` reply that left blocks without their parents, ask the sync task to sync from that peer.
- D3c (done, Fork 3, #138): fork-choice work across the two streams and real k-cluster blue-set selection, with red by depth D = 200. k is 16 in era 3 and 24 from era 4, set from the 24-hour 3-node run; see `docs/D3C_FORK_CHOICE_REVIEW.md` and `docs/D3C_FORK2_BUILD.md`.
- Merge bounds (D3c, done): a block's parents, and the parents of every block in its merge set, must be at most `MERGE_DEPTH` (200 block numbers, about 10 minutes) below its selected parent, and the merge set may hold at most `MERGE_SET_LIMIT` (100) blocks (`CanonicalDag::check_merge_bounds`, on the local and peer paths). An old private branch can no longer be merged (`test_old_private_branch_cannot_be_merged`), and one block can make a node apply at most 100 others. Miners leave out tips that would break the rule (`mergeable_parents`), so a planted tip cannot make honest blocks invalid. Still open: every merged block within the depth pays a full reward until a k-cluster rule pays nothing for red blocks; a private branch inside the 10-minute window can lower its difficulty only a little, since the LWMA window is 61 blocks. A node cut off for more than about 10 minutes has its blocks from that time refused.
- Verkle mode compiles and runs through the overlay, but was not designed or tested for.

**D4. Sponsored fees. Dropped.** Gas sponsorship was removed in network era 4. A future design would need the sponsor's PQ signature inside the transaction, over chain ID, sender, fee cap and expiry, checked by consensus with no node-local registry.

**D5. Authenticated hybrid P2P (T5). D5-1 to D5-5 done.**
- D5-1 (done): each node has a persistent ML-DSA-87 identity key (ML-DSA-65 until era 4), `{data_dir}/node_pq_key`. A key file that cannot be read stops the node instead of giving it a new identity. The node ID, logged at startup, is the Keccak-256 of the public key.
- D5-2 (done): the first stream of every connection is the auth stream. Each side signs `Keccak-256(label || role || TLS exporter secret)` with its node key, the dialer first; the listener checks the dialer before it answers. Only ML-DSA-87 is accepted (ML-DSA-65 until era 4). Inbound connections are authenticated in their own tasks, at most 64 at a time, so a stalled peer does not hold up others. The certificate verifier still accepts any certificate: the exporter binding is what authenticates, as long as the TLS key exchange holds.
- D5-3 (done): rustls moved to the `aws-lc-rs` provider, and the only key-exchange group P2P accepts is the X25519MLKEM768 hybrid (TLS 1.3 only). A peer that offers only classical groups fails the handshake: no downgrade and no plaintext fallback. The ALPN is `irondag/3`. The separate ML-KEM layer is removed (stream 0x03, the encrypted frame, the session cache, the handshake semaphore, the plaintext fallback, the `kyber` feature, the `ml-kem`, `aes-gcm` and `hkdf` dependencies, `src/pqc/kyber.rs` and `src/pqc/encryption.rs`). Chosen over the earlier plan, `HKDF(TLS exporter secret || ML-KEM shared secret)` over the custom layer: it is the standard construction, covers sync streams too, and removes code. Optional RPC TLS uses the same provider and prefers the hybrid group but still accepts classical groups.
- D5-4 (done): `--peer`, `--bootstrap-peer` and the config peer lists accept `NODE_ID@IP:PORT` (the node ID is 64 hex digits, logged at startup). A connection this node dials to a pinned address is closed (code 5) right after the auth stream if the peer proved another node ID, before the handshake, so nothing it sends is read. Saved peers keep the ID they proved (in `peers.json` and the sled peer records) and are pinned to it when redialled after a restart; a pin from the config wins, which is how an operator accepts a peer's new key. Inbound connections are not pinned: anyone can connect from their own address, so the eclipse risk is this node's own dials.
- D5-5 (done): the per-message Ed25519 signatures on gossip and sync are removed, with the Ed25519 node key (`node_key`), the key in the certificate SAN and the address-keyed TOFU maps. That key was never bound to the ML-DSA identity, so it added nothing the authenticated channel does not give. Messages keep a timestamp for clock-drift scoring. ALPN `irondag/5`, sync protocol version 3.

Impact if left: eclipse and censorship, not theft, since blocks and transactions are signed.

**D6. Replace pairing-based proofs (T6). Done by removal.** The privacy layer and the pairing-based KZG code were removed in network era 4. Verkle proofs remain placeholders; real state proofs would use hash-based commitments (Merkle/Poseidon2 or Keccak).

**D7. Proof-of-work function. Done.** B3MemHash was not memory-hard: reads were sequential, so it ran in O(1) memory. Stream B now uses Argon2d (RFC 9106, 64 MiB, one pass, one lane), whose data-dependent reads force a miner to hold the matrix; the best known trade-off attack cuts the time-area product by 1.33x. It is GPU-mineable and not ASIC-proof. Every Stream B hash runs on a fixed pool of preallocated buffers, capped at 1 GiB per node. Rides the Fork 2 genesis restart; see `docs/STREAM_B_ARGON2D.md`. Grover's speedup applies to any PoW; it is a fairness issue only.

**D8. Sync and timestamps. First step done.**
- Fork choice ranks by cumulative work. Each block's work is the work of its selected parent (the parent with the most work), plus the own work of every block it merges, plus its own; own work is difficulty times the stream's weight, 1 for Stream A and 1,000,000 for Stream B (Fork 1 step 1, `consensus::order::cumulative_work`, read through `GhostDAG::get_blue_work`). Mining tips, the block ordering and the finalized block use it, with ties broken by blue score, timestamp, then hash, so every node agrees. The score is rebuilt from stored blocks on restart; blocks older than the retained window count as zero, which keeps comparing two tips exact while the blocks only one of them has in its past are retained.
- Block numbers follow the parents: a block's number is its highest parent's number plus one (`Blockchain::expected_block_number`), checked exactly on peer blocks and set that way by the miner. Before, each miner took numbers from its own counter, and peers accepted anything up to 50 above the highest parent. After branch switches a miner's counter ran past that bound, every peer refused its blocks for good, and a 3-node run across real hosts on 2026-12-05 split into separate chains while each node still saw two peers. The counter (`BlockNumberAllocator`) is removed.
- Median time past: a block may not be stamped before the median of its 11 most recent ancestors (`Blockchain::median_time_past`), on the peer and local paths alike. It replaces a median over the last 11 blocks received. Miners stamp at least that median.
- Peer claims no longer change local state. The wipe-and-resync after 3 peers claimed a higher height is removed (the "attestations" were that map), and unvalidated sync checkpoints from peers are refused. A node can only sync from peers that hold the full history it needs.
- Full ancestry before validation: a peer block is checked only once all its parents are known, and it is rejected if the difficulty or median-time rule cannot be evaluated. Gossip requests for missing parents and blocks, and the replies to them, are now signed and framed like every other gossip message; before, the receiver dropped them, so orphans could only be resolved by the separate sync stream.
- Switching branches by verified work works for any block a node receives (D3b-3). Sync fetches a peer's heavier branch by locator, at any height, from every connected peer (D3b-5). Hardcoded or signed checkpoints for fast sync. A peer's claimed tip work decides whether a node syncs from it; a sync ends when the peer has no more blocks after the fork point, and only validated blocks are added.

**D9. Address size (T7).** Accepted for now: 20-byte addresses are required for EVM compatibility, and the attack needs the attacker to own both colliding keys (it matters for counterfactual addresses such as CREATE2). Revisit if quantum collision search becomes practical.

**D10. ECDSA inside contracts (T11).** Accepted for EVM compatibility. The `ecrecover` precompile (0x01) works as on Ethereum, so contracts that check ECDSA signatures (permit, multisig wallets, meta-transactions) run unchanged. Those checks are not quantum resistant: a quantum attacker who recovers a secp256k1 key can forge any authorization that contract accepts, even though IronDAG transactions themselves need a post-quantum signature. Contract authors who need PQ security must not rely on `ecrecover`. The same holds for the BN254 precompiles (0x06 addition, 0x07 scalar multiplication, 0x08 pairing), which work as on Ethereum so contracts can verify pairing-based proofs such as Groth16: Shor's algorithm breaks BN254, so a proof checked through them gives no quantum security. Consensus itself uses no pairing cryptography. Before roadmap 1.3, 0x01 to 0x09 were not registered and a call returned success with no output, so `ecrecover` gave address 0; that silent failure was worse than either working or refusing. 0x0a (KZG point evaluation) is Cancun and is left unregistered: a call to it acts like a call to an empty account, as on Shanghai Ethereum.

### CNSA 2.0 strength (era 4)

NSA's advisory "Immediate Actions to Push Toward Post-Quantum" (December 2026) tells national security systems to move to CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512. IronDAG is not such a system, so CNSA 2.0 does not bind it, but it is the strictest public profile. Era 4 moves the defaults to it where the stock libraries allow:

- Block headers and node identities accept ML-DSA-87 only. ML-DSA-87 is a new transaction account type (`PqAccountType::MlDsa87`) and the wallet default; ML-DSA-65 stays accepted for transactions, so existing keys keep working.
- SLH-DSA-SHA2-192s and SQIsign level III stay as opt-in category 3 schemes. CNSA 2.0 lists neither, so full compliance is not the goal.
- Keccak-256 and 20-byte addresses stay: EVM compatibility fixes them (D9).
- The ML-DSA-87 verification gas (16,000) is its measured ratio to ML-DSA-65 on the reference machine, 1.58 times (451 against 286 µs, 2026-12-12). **Open:** that run timed ML-DSA-65 at 0.29 ms, not the 0.16 ms its 10,000 gas was set from, so the whole verification gas schedule (T13) is due a re-measure.
- ML-DSA-87 passes NIST's ACVP vectors (key generation through the node's seed path, signing and verification; `src/pqc/nist_acvp.rs`), trimmed the same way as the ML-DSA-65 set in `tests/vectors/nist-acvp`.

## 4. Did we do a good job?

- **Tests.** Library suite: 485 tests, 2 ignored. Two storage migration tests can fail on Windows with a file-lock error under load and pass when run alone. New tests cover:
  - forged PQ sender rejected; owner accepted with both algorithms,
  - classical signatures rejected by the consensus rule,
  - SLH-DSA sizes and context separation, and algorithm relabeling rejected,
  - SQIsign sizes, purpose separation, key checks, malformed input, the pinned second encoding, the witness commitment and the signature gas,
  - peer blocks needing real PoW and a valid miner signature,
  - foreign genesis rejected, missing chain ID rejected,
  - a P2P peer offering only a classical TLS key exchange refused (D5-3).
- **Multi-node runs** (three nodes, each mining both streams to its own address):
  - 2026-12-05, Docker on one machine, PR #32 build, 20 minutes: same tip and equal balances in all 39 snapshots; a node stopped for 45 s rejoined and resynced.
  - 2026-12-05, two VPS hosts and one local node, D5-3 build, 28 minutes: the network split for good over block numbers (D8). Fixed in PR #36.
  - 2026-12-06, same hosts, main `b2a077b` (PRs #40 to #52, including tx hash v2 and the multisig removal), 24 minutes: 20 snapshots, every node always had 2 peers, the nodes stayed within 2 blocks and all three shared a tip in 11 snapshots. Re-read with the tip held still, balances matched at every shared tip. No errors and no refused blocks; every miner's blocks were accepted. Branch switches fell to about 30 per node (from about 110), the deepest undoing 12 blocks (from 43). The Stream B hash cost was measured on the same hosts before the run (D3C review, section 1).
  - 2026-12-05, same hosts, PR #36 build, 22 minutes: no split and no block refused for its number; the nodes stayed within 4 blocks, at least two shared a tip in every snapshot, and every miner's blocks were accepted by the others. Re-read with the tip held still, balances matched at every shared tip. Found and fixed: peer exchange spread a node's private Docker address (PR #37). Seen: each node switched branches about 100 times, up to 43 blocks deep, the same switches at the same moments on all three, so the nodes agree; how often the execution order changes is a D3c question.
- **Not verified.**
  - Longer runs, more nodes, and nodes restarting or joining late across real hosts. A hostile peer.
- **Re-check triggers.**
  - Any NIST revision to FIPS 203/204/205.
  - `slh-dsa` leaving release-candidate status (move pin).
  - A new SQIsign specification round, an attack on its isogeny problem, or a `sqisign-rs` release (re-run the spike benchmark and the malleability test before moving the pin).
  - Any change touching signature or validation paths.
  - Before mainnet: an external audit of consensus and the PQ integration.
  - Before mainnet: consensus refuses `SqiSign3` signatures on the mainnet chain ID (a check on the chain ID, with a test), unless SQIsign is a NIST standard by then and signing is constant time.
