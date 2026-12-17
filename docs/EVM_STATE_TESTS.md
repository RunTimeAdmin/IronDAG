# Ethereum state tests against IronDAG's EVM (roadmap 2.3)

IronDAG runs contracts on SputnikVM (`evm` 0.41) with Shanghai rules, its own backend (`SputnikBackend`) and its own precompiles 0x01 to 0x09. This page records how that stack does on Ethereum's GeneralStateTests and which differences were found.

## How it is run

`irondag-blockchain/examples/eth_state_tests.rs` reads the filled GeneralStateTests and runs each Shanghai case through `EvmTransactionExecutor::execute_in_block`, the path a block takes. It then compares the state root and the logs hash with the test's.

IronDAG transactions are not Ethereum transactions (post-quantum signatures, a different fee split, signature gas), so the runner does the Ethereum envelope itself: it buys the gas, refunds the unused part, pays the coinbase its tip and spends the nonce of a failed transaction. What is under test is the interpreter, IronDAG's backend, block environment and precompiles. IronDAG's own fee and transaction rules are not.

Fixtures: the `Cancun/GeneralStateTests` folder of [ethereum/legacytests](https://github.com/ethereum/legacytests) (MIT), commit `1f581b8` (4 June 2025). It holds results for Berlin to Cancun; only the Shanghai ones are used. They are not in this repository. To run:

```
git clone --depth 1 --filter=blob:none --sparse https://github.com/ethereum/legacytests
cd legacytests && git sparse-checkout set Cancun/GeneralStateTests && cd ..
cargo run --release --example eth_state_tests -- legacytests/Cancun/GeneralStateTests [folder filter]
```

`STATE_TEST_FAILURES=<file>` writes the failing case names to a file.

## In CI

`.github/workflows/state-tests.yml` runs the same fixtures (cached at commit `1f581b8`) on every pull request that touches the EVM, the block execution path, the runner or `Cargo.lock`, on pushes to main that do, weekly, and by hand. It fails if any case fails that is not in `irondag-blockchain/tests/vectors/eth-state-tests/shanghai-failures.list`: the 259 failures below (the 20 unchanged ones and the 239 that follow EIP-6780). A listed case that starts passing is reported as a notice so the list can shrink.

## Result on `main` at 9593a5c (9 December 2026)

2,807 files, 20,105 Shanghai cases.

| Outcome | Cases |
|---|---|
| Pass | 17,909 |
| Fail | 365 |
| Skipped: the test expects the transaction to be invalid | 1,019 |
| Skipped: access list (IronDAG transactions carry none) | 671 |
| Skipped: a balance or value above u128 (IronDAG balances are u128) | 80 |
| Skipped: plain transfer to an address with no code (IronDAG's native transfer path) | 23 |
| Skipped: IronDAG refuses the transaction (a direct call to a precompile) | 10 |

Pass rate of the cases run: 98.0%.

## Differences found

Three are real differences from Shanghai. They change consensus and are fixed in Fork 4 (below).

1. **Pairing precompile gas (0x08).** IronDAG charged 34,000 plus 45,000 per pair; EIP-1108 is 45,000 plus 34,000 per pair. A unit test pinned the wrong values. About 78 failing cases (`stZeroKnowledge`, `precompsEIP2929`).
2. **SELFDESTRUCT kept code and storage.** The backend's `Apply::Delete` zeroed only the balance and nonce, so a destroyed contract kept its code and storage and could still be called. Shanghai deletes the whole account. The backend also ignored `reset_storage`, the signal that an address was created again after being deleted. About 259 failing cases across `eip6780_selfdestruct`, `stSystemOperationsTest`, `stCallCodes`, `stRefundTest` and others.
3. **modexp with no base and no modulus (0x05).** IronDAG treated any length over 2^32 as out of gas. With zero base and modulus lengths the EIP-2565 complexity is zero, so Ethereum charges the 200 minimum whatever the exponent length. 8 cases (`stPreCompiledContracts/modexp` 12 to 15 and 76 to 79).

With the first two patched by hand, 18,246 of 18,274 cases passed (99.8%). The 28 left were the 8 modexp cases and the 20 below.

## After Fork 4

With all three fixed, 18,254 of 18,274 cases pass (99.9%), and no case that passed before fails. The 20 left are those below.

## SELFDESTRUCT follows EIP-6780 (H-1)

Shanghai's SELFDESTRUCT deletes every self-destructed contract, so IronDAG cleared all of its storage slots one by one for a fixed gas cost, and a CREATE2 factory could repeat that on every re-creation (H-1 in the 10 December review). SELFDESTRUCT now follows EIP-6780 from Cancun: it deletes an account only in the transaction that created it. The other Shanghai rules stay. IronDAG has no TSTORE, MCOPY or blob transactions.

Run on 10 December 2026 with the same fixtures:

| Expected results | Pass | Fail |
|---|---|---|
| Shanghai | 18,015 | 259 |
| Cancun (the runner's `FORK` set to `"Cancun"` for this run only) | 17,960 | 472 |

All 239 cases that now fail against Shanghai pass against Cancun's expected results, the whole `eip6780_selfdestruct` folder included. They are the SELFDESTRUCT cases of `stSystemOperationsTest`, `stCallCodes`, `stCallDelegateCodes*`, `stStaticCall`, `stRandom` and others. The other 20 Shanghai failures are the ones below and fail against Cancun too. The rest of the Cancun failures are features IronDAG does not have: blob transactions (`eip4844_blobs`, 221), transient storage (`eip1153_tstore`, `stEIP1153-transientStorage`, 85), MCOPY (`eip5656_mcopy`, `stEIP5656-MCOPY`, 116) and `stPreCompiledContracts` (23, which all pass against Shanghai, so most likely the point evaluation precompile). 7 more, in `stBadOpcode` and `stSpecialTest`, were not looked at.

The runner still scores Shanghai results, so its pass count against Shanghai is now 18,015 of 18,274 (98.6%).

## Data sent to an address without code (Fork 5)

Below Fork 5 a block skips a transaction with data to an address without code, a precompile included, so the runner skipped those cases. From Fork 5 on they run as on Ethereum (SPEC EVM-7), and the runner now uses Fork 5 rules. That adds 20 cases: the 10 direct calls to a precompile and 10 of the 23 plain transfers. All 20 pass. The other 13 plain transfers carry no data and are still skipped, because they take IronDAG's native transfer path.

## Remaining failures, not changed

| Cases | Folder | Reason |
|---|---|---|
| 10 | `stSStoreTest/InitCollisionParis`, `stCreate2/create2collisionStorageParis`, `stCreate2/RevertInCreateInInitCreate2Paris`, `stRevertTest/RevertInCreateInInit_Paris`, `stExtCodeHash/dynamicAccountOverwriteEmpty_Paris` | Creating a contract at an address that already holds storage but no code or nonce. On Ethereum this state only exists in tests (EIP-7610); IronDAG creates no such accounts either. |
| 5 | `eip3860_initcode` (empty), `stTransactionTest/EmptyTransaction3`, `stTransactionTest/TransactionSendingToEmpty`, `stHomesteadSpecific/createContractViaTransactionCost53000` | A contract creation with empty init code. IronDAG reads `to` = zero with no data as a call to the zero address, not a creation. |
| 2 | `stStaticCall/static_Call50000_ecrec` | Balances start at exactly u128::MAX and the refund pushes one past it, so `basic.balance.as_u128()` in the backend panics. IronDAG's total supply is about 2^94, so no real balance gets near this. |
| 1 | `vmTests/blockInfo` | GASLIMIT returns IronDAG's block gas limit, not the test's. Expected. |
| 2 | `stRandom/randomStatetest384`, `stRevertTest/LoopCallsDepthThenRevert2` | Not diagnosed. |
