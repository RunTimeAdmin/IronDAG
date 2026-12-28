# Updating a node

Consensus changes on the public testnet start at a block number (see the [testnet policy](testnet/POLICY.md)). A node needs a version that knows the number before the chain gets there. After it, an older node goes on alone with the old rules, and updated nodes disconnect it.

| Fork | Starts at | About | Oldest release that has it |
|------|-----------|-------|----------------------------|
| Fork 5 | block 525,000 | 5 January 2027 | `v0.51.0-testnet` |
| Fork 6 | block 1,000,000 | 27 January 2027 | `v0.53.0-testnet` |

The dates move with the pace of the chain. If you update anyway, take the [newest release](https://github.com/RunTimeAdmin/IronDAG/releases) whose name starts with `v0.` (the `desktop-` ones are the wallet).

## Is my node ready?

Ask it. This method needs no API key:

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"irondag_getNetworkHealth","params":[]}' \
  http://127.0.0.1:8546
```

`forks` in the reply has to list both `fork5` at 525000 and `fork6` at 1000000, with the blocks left until each. If one is missing, your version doesn't know it. The node also logs `Fork 5 rules apply from block 525000` when it starts, and the same for Fork 6.

If `peers_on_newer_rules` is above 0, a peer says it knows a fork that your node doesn't. Look for a newer release.

## Update

1. Download the release for your system and check it as in [Reproducible builds](../REPRODUCIBLE_BUILDS.md#check-a-downloaded-binary), or build the release's tag yourself.
2. Stop the node with Ctrl+C or `pkill irondagd` and wait until it has exited.
3. Copy the data directory if you may want to go back. A new version can change the storage format, and the old one then refuses the directory. The copy holds your node's key, so keep it private.
4. Start the new version with the same options and data directory.
5. Ask it for its forks again, and compare its height with the [explorer](https://explorer.irondag.io).

## I missed the fork

Update as above and keep your data. When the node starts, it removes the blocks it stored under the old rules, goes back to the last good block and syncs the rest from its peers. The log says how many it removed:

```
20 stored blocks were made under other consensus rules; going back to the last block before them
```

Rewards your node mined in those blocks are gone, because the other nodes never had them. Transactions that were only in those blocks have to be sent again.
