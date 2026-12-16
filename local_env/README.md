# Local testnet

The scripts that run several nodes on one machine are in [`scripts/`](../scripts). Run them from the repository root in PowerShell.

```powershell
# Build and start three mining nodes. Deletes the data of the last run.
.\scripts\local_multinode.ps1

# Check that they respond, agree and take a transaction
.\scripts\test_local_cluster.ps1

# Stop them
.\scripts\stop_local_nodes.ps1
```

| Node | P2P port (UDP) | RPC port | Data folder |
|------|----------------|----------|-------------|
| 1 | 8080 | 8546 | `data_node1` |
| 2 | 8082 | 8547 | `data_node2` |
| 3 | 8084 | 8548 | `data_node3` |

They run with `--rpc-no-auth`, so RPC takes no key, and listen for RPC on this machine only. `.\scripts\local_two_nodes.ps1` starts one miner and one peer in two windows instead.

## Dashboard

`node-dashboard.html` shows height, peers and TPS for the three nodes. The nodes accept browser requests from `http://localhost:3000`, so serve the folder there:

```powershell
cd local_env
python -m http.server 3000
```

Then open `http://localhost:3000/node-dashboard.html`.

## Other files

- `example-config.toml`: a config file for `irondagd --config`
- `testnet-genesis.json`: an example for `--genesis-file`
