#!/bin/sh
# Dead-man check for a testnet node: pings a Healthchecks.io check while the chain
# has a recent block, and reports a failure when it does not. A stalled chain, a
# dead node or a dead host all end the "up" pings, so Healthchecks alerts either way.
#
# Install on the node's host, next to docker-compose.yml and .env:
#   1. Add HC_PING_URL=<the check's ping URL> to .env (never commit it).
#   2. Copy this file to the same folder and chmod +x it.
#   3. crontab -e:  */5 * * * * /opt/irondag-testnet/stall-ping.sh
#   4. On Healthchecks.io set the check's period to 5 minutes, grace to 10.
#
# Reads IRONDAG_API_KEY and HC_PING_URL from .env; the RPC is the node's loopback
# port from the compose file.
set -u
cd "$(dirname "$0")" || exit 1
MAX_AGE=${MAX_AGE:-600}
RPC=${RPC:-http://127.0.0.1:28546}
env_value() { sed -n "s/^$1=//p" .env | head -n 1; }
KEY=$(env_value IRONDAG_API_KEY)
PING=$(env_value HC_PING_URL)
[ -n "$PING" ] || { echo "HC_PING_URL is not set in .env" >&2; exit 1; }

tip=$(curl -s -m 15 -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"eth_getBlockByNumber","params":["latest",false],"id":1}' \
  "$RPC" | sed -nE 's/.*"timestamp":"0x([0-9a-fA-F]+)".*/\1/p')
now=$(date +%s)
if [ -z "$tip" ]; then
  curl -fsS -m 10 --retry 3 --data-raw "RPC did not answer" "$PING/fail" >/dev/null
  exit 0
fi
age=$((now - $(printf '%d' "0x$tip")))
if [ "$age" -le "$MAX_AGE" ]; then
  curl -fsS -m 10 --retry 3 --data-raw "newest block ${age}s old" "$PING" >/dev/null
else
  curl -fsS -m 10 --retry 3 --data-raw "chain stalled: newest block ${age}s old" "$PING/fail" >/dev/null
fi
