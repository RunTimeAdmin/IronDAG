# Grafana dashboards

Five dashboards for an IronDAG node, with a Compose file that runs Prometheus and Grafana next to it.

## Start it with Docker

The node needs two settings:

- A fixed RPC API key, from `IRONDAG_API_KEY` or `--rpc-api-key` (at least 32 characters). `/metrics` answers only with the key, and without a fixed one the node makes a new key at every start.
- `--rpc-bind 0.0.0.0`. A node that listens on `127.0.0.1` answers only requests made to this machine by that address or as `localhost`, and Prometheus asks from inside a container. This opens TCP port 8546 to your network, so keep it closed to other machines in your firewall.

Then start Prometheus and Grafana with the same key:

```bash
cd grafana
IRONDAG_API_KEY=<node API key> GRAFANA_ADMIN_PASSWORD=<choose a password> docker compose up -d
```

In PowerShell:

```powershell
cd grafana
$env:IRONDAG_API_KEY = "<node API key>"
$env:GRAFANA_ADMIN_PASSWORD = "<choose a password>"
docker compose up -d
```

Every `docker compose` command below needs both variables too. To set them once, put them in a `.env` file in this folder, and never commit it.

Then open:

- Grafana at http://localhost:3001. Log in as `admin` with the password you chose. The five dashboards are under Dashboards.
- Prometheus at http://localhost:9090/targets. The `irondag-node` target should be UP.

The first start can take several minutes on a slow disk, while Grafana creates its database. Until then its page does not open.

Both listen on this machine only. `docker compose down` stops them and keeps the data.

### A node on another port or machine

Change the target in `prometheus/prometheus.yml`, then run `docker compose restart prometheus`:

```yaml
- targets: ['host.docker.internal:8546']
```

`localhost` doesn't work there, because inside the container it means the container.

## Use your own Prometheus and Grafana

Add this job to your Prometheus config:

```yaml
scrape_configs:
  - job_name: 'irondag-node'
    metrics_path: '/metrics'
    authorization:
      credentials_file: /path/to/a/file/with/the/api/key
    static_configs:
      - targets: ['localhost:8546']
```

In Grafana, add Prometheus as the default data source, then import the JSON files from `dashboards/`.

## Dashboards

| File | Shows |
|------|-------|
| `irondag-overview.json` | Blocks, transactions, peers, pool size, block sizes, message rates |
| `irondag-mining.json` | Blocks this node mined per stream (A, B, C) and its rewards |
| `irondag-network.json` | Peers, and messages sent and received |
| `irondag-transactions.json` | Transactions processed, pool size, transactions per second and per block |
| `irondag-adversarial.json` | Refused blocks by reason, orphans, reorgs, red blocks and banned peers, for the [adversarial testnet program](../docs/testnet/ADVERSARIAL.md) |

## When a panel is empty

Ask the node first:

```bash
curl -H "X-API-Key: $IRONDAG_API_KEY" http://localhost:8546/metrics
```

In PowerShell:

```powershell
curl.exe -H "X-API-Key: $env:IRONDAG_API_KEY" http://localhost:8546/metrics
```

A `401` means the key is wrong. If that call works, look at the target's error in Prometheus:

- `401`: Prometheus was started with another key. Set the right one and run `docker compose up -d --force-recreate`.
- `403`: the node listens on `127.0.0.1`. Start it with `--rpc-bind 0.0.0.0`.
- `connection refused`: the node isn't running, listens on another port, or (on Linux) listens on `127.0.0.1`.

A node that has just started also has little to show. Panels that use a rate need a few minutes of data.

`docker compose logs prometheus` and `docker compose logs grafana` show the rest.

## Metrics

| Metric | Meaning |
|--------|---------|
| `irondag_block_height` | Height of the chain |
| `irondag_blocks_mined_total` | Blocks this node mined |
| `irondag_blocks_mined_stream_a_total` (also `_b_`, `_c_`) | The same, per stream |
| `irondag_mining_rewards_total` | Rewards for those blocks, in base units (1 IDAG = 10^18) |
| `irondag_blocks_received_total` | Blocks from peers added to the chain |
| `irondag_block_size_bytes` | Size of the blocks this node mined |
| `irondag_transactions_processed_total` | Transactions in the chain |
| `irondag_transaction_pool_size` | Transactions waiting in the pools |
| `irondag_transactions_per_second` | Transactions per second over the last minute |
| `irondag_peers_connected` | Connected peers |
| `irondag_messages_sent_total`, `irondag_messages_received_total` | Messages to and from peers |

The node's `/metrics` page lists all of them, each with a line saying what it counts.
