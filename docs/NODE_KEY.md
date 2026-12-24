# Changing a node's identity key

A node's ID is the Keccak-256 hash of its ML-DSA-87 public key. The key is the 32-byte file `node_pq_key` in the data directory. A new key is a new node ID, and every peer that expects the old ID refuses the node until its pin is changed. With two nodes pinned to each other, that cuts both of them off.

The key only proves who the node is to its peers. It holds no funds and doesn't sign blocks or transactions.

The commands are for the Docker setup in [`deploy/public-testnet`](../deploy/public-testnet), where the container is `irondag-testnet-node` and the volume `irondag-testnet_data`. Use the image your node runs in place of `IMAGE`. They were run on local containers with image `testnet55` on 24 December 2026.

## What a peer expects

A pin in the config, `--peer NODE_ID@IP:PORT` (`IRONDAG_PEER` in `.env`), accepts only that ID at that address, whichever side opens the connection.

A node also saves the ID that each peer it dialled proved, and pins it again at its next start. So a node with a plain `IP:PORT` can refuse a changed peer too, and restarting it doesn't help. Give it the new ID in the config, which wins over the saved one.

## Read the ID

```bash
docker logs irondag-testnet-node 2>&1 | grep -o 'Node ID: [0-9a-f]*' | tail -1
```

The log rotates, so keep the ID with your notes. It is public.

## Back up the key

```bash
umask 077
docker exec irondag-testnet-node cat data/node_pq_key > node_pq_key.backup
wc -c node_pq_key.backup    # 32
```

Store the backup encrypted and off the machine. Whoever has it can claim to be your node.

## Restore the key

Use this when the data directory was lost and the key wasn't leaked. The node gets its old ID back and no peer has to change anything. The volume has to exist, so on a new machine start the node once first.

```bash
docker stop irondag-testnet-node
docker run --rm -i --network none -v irondag-testnet_data:/app/data --entrypoint sh IMAGE \
  -c 'umask 077; cat > data/node_pq_key.new && mv -f data/node_pq_key.new data/node_pq_key' \
  < node_pq_key.backup
docker start irondag-testnet-node
```

Read the ID again and compare it with your notes.

## Change to a new key

Make the new key first, while the node still runs. The peers are then apart only for the restarts.

1. On the node that changes, start a second node with no network and its own folder. It makes a key and logs its ID.

   ```bash
   docker run -d --name new-key --network none -v irondag-testnet_data:/app/data IMAGE \
     --data-dir data/new-key --no-mining --miner-address 2222222222222222222222222222222222222222
   sleep 10
   docker logs new-key 2>&1 | grep -o 'Node ID: [0-9a-f]*' | tail -1
   docker rm -f new-key
   ```

2. On every peer, put the new ID in `IRONDAG_PEER` in `.env`. The running container doesn't read it yet.

3. On the node that changes, swap the key.

   ```bash
   docker stop irondag-testnet-node
   docker run --rm --network none -v irondag-testnet_data:/app/data --entrypoint sh IMAGE \
     -c 'mv data/node_pq_key data/node_pq_key.old && mv data/new-key/node_pq_key data/node_pq_key && rm -r data/new-key'
   docker start irondag-testnet-node
   ```

4. Right after that, on every peer:

   ```bash
   docker compose up -d
   ```

   `docker compose restart` isn't enough: it keeps the old `.env` values.

5. Check it as below, then back up the new key and delete `data/node_pq_key.old`.

Do steps 3 and 4 within a few minutes. Until both are done each node mines its own chain. Once more than 24 blocks were mined on the other side, the blocks of the losing side earn nothing ([SPEC.md](../SPEC.md) DAG-7, RWD-3). Past 200 blocks a node refuses to switch to the other's chain at all (DAG-10).

If the node lost its key and there is no backup, it makes a new one when it starts. Read its ID and do steps 2 and 4 on every peer.

## If the key leaked

Change it now, with the steps above, and never restore a backup of it. There is no list of revoked IDs: the old one stops working only where a peer's pin changes, so tell everyone who pinned your node.

With a leaked key someone can prove your node's ID. To pass as your node to a peer that pinned it, they also have to answer at your node's address.

A key that leaked from the machine itself means the rest of the machine did too. Rebuild it, and change `IRONDAG_API_KEY` and the SSH keys as well.

## Check the result

On both sides, the log names the other node's ID and shows no refusal:

```bash
docker logs --since 5m irondag-testnet-node 2>&1 | grep -E 'authenticated as node|Dropping|Rejecting'
```

The peer count is at least `0x1`:

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"net_peerCount","params":[]}' http://127.0.0.1:28546
```

| Log line | What it means |
|---|---|
| `proved node X, not the pinned node Y` | This node still expects the old ID Y. Set the pin to X if you know X is right. |
| `its node ID does not match the pin` | The same, on a connection the peer opened. |
| `holds 31 bytes, expected a 32-byte ML-DSA-87 seed` | The key file is damaged and the node stopped. Restore it from the backup. |
| `Permission denied` on `node_pq_key` | The file belongs to another user. In the container it has to belong to `irondag`. |

A node whose key file is there but can't be read stops. It never replaces the key on its own.
