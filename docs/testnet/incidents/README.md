# Testnet incidents

Post-mortems for the public testnet, one file per incident, named `YYYY-MM-DD-short-name.md`. The [testnet policy](../POLICY.md#post-mortems) says what needs one: any reset, the chain not adding blocks for 30 minutes or more, both always-on nodes down for 30 minutes or more, and every confirmed finding from the [adversarial program](../ADVERSARIAL.md).

## Template

```markdown
# <What happened, in one line>

- **When:** start and end, UTC
- **Impact:** what users and nodes saw
- **Detected by:** alarm, a user, a participant (credit them)

## Timeline
## Cause
## Fix
## What changes so it doesn't happen again
```

## Since the no-reset policy (era 4, 2026-12-12)

None yet.

## Before the policy

The testnet ran before the policy from 6 December 2026. In that time it was reset four times, each on purpose, to ship consensus changes that had no height-activated fork path. Each reset is recorded in the pull request that changed `deploy/public-testnet/`:

| Date (UTC) | Reset to | Why | Record |
|------------|----------|-----|--------|
| 2026-12-06 | Fork 1 | Cumulative work committed in the header, Stream B work weighted ([#63](https://github.com/RunTimeAdmin/IronDAG/pull/63), [#65](https://github.com/RunTimeAdmin/IronDAG/pull/65)) | testnet started that day in [#62](https://github.com/RunTimeAdmin/IronDAG/pull/62); no separate record |
| 2026-12-08 14:20 | Fork 2 | Argon2d on Stream B, One DAG, Stream B weight | [#127](https://github.com/RunTimeAdmin/IronDAG/pull/127) |
| 2026-12-09 06:17 | Era 3 | Fork 3 k-cluster colouring, SQIsign accounts, binary encoding | [#141](https://github.com/RunTimeAdmin/IronDAG/pull/141) |
| 2026-12-12 06:05 | Era 4 | CNSA 2.0 (ML-DSA-87, ML-KEM-1024), Fork 4 EVM rules, k = 24, removals | [#192](https://github.com/RunTimeAdmin/IronDAG/pull/192) |

Two outages from that time had no post-mortem when they happened. These are short summaries:

- **2026-12-07, rejoin freeze.** Rejoining the two nodes froze both. A gossip write held the stream map with no timeout, an orphan reply was sent while holding the chain lock, startup re-sent the whole chain as gossip, and saved peers refused inbound after a restart. Fixed in [#75](https://github.com/RunTimeAdmin/IronDAG/pull/75), [#77](https://github.com/RunTimeAdmin/IronDAG/pull/77) and [#79](https://github.com/RunTimeAdmin/IronDAG/pull/79).
- **2026-12-09 21:55 to 2026-12-10 19:32, 21-hour stall.** Both nodes stopped adding blocks at height 12,941 after banning a third node that dropped mid-write. Nothing raised an alarm: the containers, RPC and miners all looked healthy. The cause was a deadlock in the ban path, fixed in [#164](https://github.com/RunTimeAdmin/IronDAG/pull/164). The stall alarm in [#165](https://github.com/RunTimeAdmin/IronDAG/pull/165) and the dead-man ping on node A came out of it. Record: [#166](https://github.com/RunTimeAdmin/IronDAG/pull/166).
