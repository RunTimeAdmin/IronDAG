# P2P transport limits (roadmap 3.2)

Every P2P connection, dialled or accepted, uses the same QUIC transport limits
(`quic_transport::p2p_transport_limits`). Before December 2026 both sides used
quinn's defaults.

| Limit | quinn default | IronDAG |
|---|---|---|
| Bidirectional streams a peer may have open | 100 | 16 (`MAX_PEER_STREAMS`) |
| Unidirectional streams | 100 | 0 (the protocol uses none, and the node never accepted them) |
| Unread bytes per stream | 1.25 MB | 2 MiB (`STREAM_RECEIVE_WINDOW`) |
| Unread bytes per connection | unlimited | 4 MiB (`CONNECTION_RECEIVE_WINDOW`) |
| Send buffer per connection | 10 MB | 4 MiB |
| Datagram buffers | 1.25 MB in, 1 MB out | 4 KiB each (only the 64-byte stale-connection probe is sent) |

Other limits that were already in place:

- At most 64 inbound connections in the TLS handshake or authentication at once
  (`MAX_PENDING_INBOUND`), and at most 8 of them from one address
  (`MAX_PENDING_PER_IP`; an IPv6 peer's /64 counts as one); more are refused.
- 10 s to finish authentication (`AUTH_TIMEOUT`), 12 KiB per auth message
  (`MAX_AUTH_MESSAGE`; an ML-DSA-87 proof is about 7.3 KB).
- 10 MiB per gossip message (`network::MAX_MESSAGE_SIZE`). A sync reply is at most
  5 MiB (`MAX_SYNC_RESPONSE_SIZE`), or 8 MiB when it carries each public key once
  (`MAX_KEYS_ONCE_RESPONSE_SIZE`).
- Per-IP bans, offense counts and verification budgets, with IPv6 grouped by /64
  (N-4, D-3), so a fresh node identity does not reset them; peer pinning (D5-4).
- At most 4 connections per IPv4 address, inbound and outbound together
  (`MAX_CONNECTIONS_PER_IP`; loopback exempt), and 10 per /16.

## What one peer can make a node hold

The worst case is a peer whose streams the node never reads: the most it can make
the node buffer is the connection's receive window, 4 MiB, however many streams it
writes to. The node's peer cap (`max_peers`, 50 by default) bounds the total at
about 200 MiB of unread stream data, plus the 64 connections still authenticating,
which can each hold up to the same 4 MiB while their 10 s run out.

With quinn's defaults a peer could open 200 streams and the connection window was
unlimited, so the bound was about 250 MB per connection (100 bidirectional and 100
unidirectional streams at 1.25 MB each).

## Measured

`examples/p2p_stress.rs` runs a victim that uses the node's endpoint and
authentication and never reads anything, and an attacker whose connections each
authenticate with their own ML-DSA identity, open every stream the victim allows,
write until flow control stops them (or 5 s pass) and send 2,000 1 KiB datagrams.
The victim's memory and CPU were sampled from outside (Windows 10, release build,
11 December 2026).

| Attack | Streams per connection | Unread data accepted per connection | Victim memory growth | Victim CPU |
|---|---|---|---|---|
| 4 connections, quinn defaults (main before this change) | 99 bidi + 100 uni | 42.6 MiB in 5 s, still climbing | 201.5 MiB | 1.5 s |
| 4 connections, these limits | 15 bidi, 0 uni | 3.99 MiB | 21.1 MiB | 0.2 s |
| 50 connections, these limits | 15 bidi, 0 uni | 3.99 MiB | 233.1 MiB | 2.2 s |

The 15 streams are the 16 allowed minus the auth stream. The defaults run used only
4 connections because the unlimited window could otherwise take gigabytes.

To reproduce:

```text
cargo run --release --example p2p_stress -- victim 127.0.0.1:47000
cargo run --release --example p2p_stress -- attack 127.0.0.1:47000 50
```

The tests in `quic_transport` check the stream limit, the absence of
unidirectional streams and the connection window from both sides of a connection.
