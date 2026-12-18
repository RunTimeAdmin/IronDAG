# IronDAG Grafana Dashboards

This directory contains Grafana dashboard configurations for monitoring the IronDAG blockchain node.

## Quick Start

### Option 1: Docker Compose (Recommended)

1. **Start the monitoring stack:**
   ```bash
   cd grafana
   GRAFANA_ADMIN_PASSWORD=<choose a password> docker-compose up -d
   ```

2. **Access Grafana:**
   - Open http://localhost:3001 (Note: Port 3001 is used if 3000 is already in use)
   - Login with: `admin` and the `GRAFANA_ADMIN_PASSWORD` you set
   - Dashboards will be automatically loaded

3. **Access Prometheus:**
   - Open http://localhost:9090
   - Verify that `irondag-node` target is UP

### Option 2: Manual Setup

#### Prerequisites
- Prometheus installed and running
- Grafana installed and running

#### Setup Prometheus

1. **Copy `prometheus/prometheus.yml` to your Prometheus config directory**

2. **Update the target URL** in `prometheus.yml`:
   ```yaml
   - targets: ['localhost:8546']  # Change to your node's RPC port
   ```

3. **Start Prometheus:**
   ```bash
   prometheus --config.file=prometheus.yml
   ```

#### Setup Grafana

1. **Add Prometheus as a data source:**
   - Go to Configuration → Data Sources
   - Add Prometheus
   - URL: `http://localhost:9090`
   - Save & Test

2. **Import Dashboards:**
   - Go to Dashboards → Import
   - Upload each JSON file from `dashboards/` directory:
     - `irondag-overview.json`
     - `irondag-mining.json`
     - `irondag-network.json`
     - `irondag-transactions.json`

## Available Dashboards

### 1. IronDAG Blockchain Overview
**File:** `dashboards/irondag-overview.json`

Comprehensive overview dashboard showing:
- Total blocks mined
- Transactions processed
- Peers connected
- Transactions per second
- Block mining rate
- Transaction pool size
- Block size distribution
- Network message rates

### 2. IronDAG Mining Metrics
**File:** `dashboards/irondag-mining.json`

BraidCore Mining specific metrics:
- Blocks mined per stream (A, B, C)
- Total mining rewards
- Mining rate by stream
- Rewards over time
- Stream distribution (pie chart)
- Block mining rate

### 3. IronDAG Network Metrics
**File:** `dashboards/irondag-network.json`

P2P network metrics:
- Connected peers
- Messages sent/received totals
- Message rate
- Network throughput
- Peer connection status
- Message send/receive ratio

### 4. IronDAG Transaction Metrics
**File:** `dashboards/irondag-transactions.json`

Transaction processing metrics:
- Total transactions processed
- Transaction pool size
- Transactions per second
- Transaction processing rate
- Transactions per block
- Throughput efficiency

### 5. IronDAG Adversarial Testnet
**File:** `dashboards/irondag-adversarial.json`

What peers are doing to the node, for the [adversarial testnet program](../docs/testnet/ADVERSARIAL.md) (roadmap 4.3):
- Blocks refused, by reason (proof of work per stream, unchecked Stream B, signature, parents, timestamp, size, commitment, reorg too deep)
- Orphan pool size, orphans stored and evicted
- Reorgs, blocks undone and the deepest reorg since the node started
- Red share of the DAG
- Peers connected and banned

## Metrics Endpoint

The IronDAG node exposes metrics at:
```
http://localhost:8546/metrics
```

Make sure your Prometheus configuration points to this endpoint. A node with an API key (every node started with `IRONDAG_API_KEY` or `--rpc-api-key`) answers `/metrics` only with that key, as an `X-API-Key` header or as `Authorization: Bearer <key>`. The bundled Prometheus configs send it from the `irondag_api_key` Compose secret, which reads `IRONDAG_API_KEY`.

## Customization

### Adding New Panels

1. Open Grafana
2. Edit the dashboard
3. Add new panel
4. Use Prometheus queries like:
   ```promql
   irondag_blocks_mined_total
   rate(irondag_transactions_processed_total[5m])
   ```

### Modifying Refresh Intervals

Edit the `refresh` field in each dashboard JSON:
```json
"refresh": "10s"  // Change to desired interval
```

### Time Range

Edit the `time` field in each dashboard JSON:
```json
"time": {
  "from": "now-1h",  // Change default time range
  "to": "now"
}
```

## Troubleshooting

### Prometheus Can't Scrape Metrics

1. **Check if metrics endpoint is accessible:**
   ```bash
   curl -H "X-API-Key: $IRONDAG_API_KEY" http://localhost:8546/metrics
   ```

2. **Verify Prometheus target status:**
   - Go to http://localhost:9090/targets
   - Check if `irondag-node` is UP

3. **Check firewall/network:**
   - Ensure port 8546 is accessible
   - For Docker, use `host.docker.internal` instead of `localhost`

### Grafana Shows "No Data"

1. **Verify data source connection:**
   - Go to Configuration → Data Sources
   - Test the Prometheus connection

2. **Check time range:**
   - Ensure you're viewing a time range where data exists
   - Try "Last 5 minutes" or "Last 1 hour"

3. **Verify metrics are being collected:**
   - Go to Prometheus → Graph
   - Query: `irondag_blocks_mined_total`
   - Should return a value if metrics are working

### Docker Network Issues

If using Docker and metrics aren't accessible:

1. **For Windows/Mac:**
   - Use `host.docker.internal:8546` in Prometheus config

2. **For Linux:**
   - Use `host.docker.internal:8546` or add `network_mode: host` to docker-compose

## Metrics Reference

### Block Metrics
- `irondag_blocks_mined_total` - Total blocks mined
- `irondag_blocks_received_total` - Blocks from peers added to the chain
- `irondag_block_size_bytes` - Size of the blocks this node mined

### Transaction Metrics
- `irondag_transactions_processed_total` - Transactions in the chain
- `irondag_transaction_pool_size` - Transactions waiting in the pools
- `irondag_transactions_per_second` - Transactions per second over the last minute

### Network Metrics
- `irondag_peers_connected` - Number of connected peers
- `irondag_messages_sent_total` - Messages sent to peers
- `irondag_messages_received_total` - Messages received from peers

### Mining Metrics
- `irondag_blocks_mined_stream_a_total` - Stream A blocks
- `irondag_blocks_mined_stream_b_total` - Stream B blocks
- `irondag_blocks_mined_stream_c_total` - Stream C blocks
- `irondag_mining_rewards_total` - Total mining rewards (in smallest unit)

## Advanced Usage

### Alerting

You can set up alerts in Grafana based on these metrics:

**Example Alert Rules:**
- Transaction pool size > 100,000
- Peers connected = 0
- TPS < 1 for 5 minutes
- Block mining rate = 0 for 10 minutes

### Exporting Dashboards

To export a dashboard:
1. Open the dashboard in Grafana
2. Click the gear icon (Settings)
3. Click "JSON Model"
4. Copy the JSON
5. Save to a file

### Sharing Dashboards

Dashboards can be shared via:
- Grafana Cloud
- Export as JSON
- Grafana snapshot URLs

## Support

For issues or questions:
1. Check the IronDAG documentation
2. Review Prometheus logs: `docker-compose logs prometheus`
3. Review Grafana logs: `docker-compose logs grafana`

