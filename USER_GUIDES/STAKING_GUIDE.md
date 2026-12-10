# IronDAG Staking

IronDAG has no staking. It is proof of work: blocks are mined on two streams (Blake3 on Stream A, Argon2d on Stream B), and miners earn the block rewards. There are no validators, no delegation, no staking rewards and no slashing in consensus.

An earlier version of this guide described validator and delegator staking with reward rates and commands. None of that exists, and the commands it listed (`IronDAG-validator`, `IronDAG-wallet delegate`) were never built.

## Oracle registration

The node has an oracle registry (`src/oracles/`). `irondag_registerOracle` takes an address, the feed types and a `stake_amount`, and refuses amounts below 1 IDAG. That stake is a number kept in the node's memory:

- No tokens are locked or moved on chain.
- It is not saved to disk, so it is gone when the node restarts.
- It plays no part in consensus.
- Each node keeps its own registry.

It is not a way to earn rewards.

## Earning IDAG

Mine blocks. See the [Mining Guide](../docs/MINING_GUIDE.md).
