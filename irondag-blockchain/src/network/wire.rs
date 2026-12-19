//! Message types, framing limits, message times and stream writes.

use super::*;

/// Maximum network message size (10MB - DoS protection)
pub const MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// How often a peer's reader, waiting for a message, checks whether the node stopped.
pub(super) const IDLE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the rest of an announced message may take. The sender gives up on its
/// write sooner (`GOSSIP_WRITE_TIMEOUT`).
pub(super) const MESSAGE_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Most addresses in one peer exchange message, sent or read.
pub(super) const MAX_PEERS_SHARED: usize = 20;

/// Most saved peers loaded at startup.
pub(super) const MAX_SAVED_PEERS: usize = 64;

/// Most bytes of blocks or transactions in one reply. Leaves room for the rest of the
/// message: a peer drops a frame over `MAX_MESSAGE_SIZE`.
pub(super) const MAX_REPLY_BYTES: usize = MAX_MESSAGE_SIZE - 1024;

/// Largest gossip handshake read from a peer. A real one is an address and a few
/// integers.
pub(super) const MAX_HANDSHAKE_SIZE: usize = 4 * 1024;

// Protocol v2: All messages use frame byte prefix
// v1 peers (without framing) will fail to connect - this is intentional
// as we're pre-mainnet and can break wire format

/// Frame byte for messages. Encryption is the QUIC TLS session (hybrid key
/// exchange, D5-3); 0x01, the frame of the removed ML-KEM layer, is refused.
pub(super) const MSG_FRAME_PLAINTEXT: u8 = 0x00;

/// A network message with the sender's clock time.
///
/// Carries no signature: the QUIC connection it arrives on is the authentication
/// (TLS 1.3 with hybrid ML-KEM key exchange, then the peer's ML-DSA-87 identity
/// proof, D5-2). The timestamp feeds the receiver's clock-drift scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestampedMessage {
    /// The actual message payload
    pub message: NetworkMessage,
    /// Sender's clock (Unix epoch seconds)
    pub timestamp: u64,
}

/// Wrap a message with this node's clock time.
pub(super) fn timestamped(message: NetworkMessage) -> TimestampedMessage {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    TimestampedMessage { message, timestamp }
}

/// How far a message's timestamp may be from this node's clock, in seconds.
pub(super) const MESSAGE_TIME_WINDOW_SECS: u64 = 300;

/// Seconds since the Unix epoch by this node's clock.
pub(super) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where a gossip message's timestamp falls against this node's clock.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum GossipTime {
    /// Within the window.
    InWindow,
    /// Older than the window. A node that fell behind reads its queued messages
    /// late, so this says as much about this node as about the sender: the message
    /// is dropped, and the sender is not penalized. On 2026-12-09 a node starved of
    /// CPU penalized its peers for exactly this, banned them and split the testnet.
    Stale,
    /// Ahead of the window: the sender's clock is fast. Falling behind cannot cause
    /// this, so the sender is penalized.
    Ahead,
}

pub(super) fn gossip_time(timestamp: u64, now: u64) -> GossipTime {
    if timestamp > now + MESSAGE_TIME_WINDOW_SECS {
        GossipTime::Ahead
    } else if timestamp < now.saturating_sub(MESSAGE_TIME_WINDOW_SECS) {
        GossipTime::Stale
    } else {
        GossipTime::InWindow
    }
}

/// Reputation docked for a gossip timestamp ahead of this node's clock by more than
/// 2 minutes. Timestamps behind it are not docked, for the reason under
/// `GossipTime::Stale`; the handshake still refuses a peer whose clock is more
/// than 5 minutes off either way.
pub(super) fn clock_drift_penalty(timestamp: u64, now: u64) -> Option<f64> {
    let ahead = timestamp.saturating_sub(now);
    if ahead > 240 {
        Some(15.0)
    } else if ahead > 180 {
        Some(10.0)
    } else if ahead > 120 {
        Some(5.0)
    } else {
        None
    }
}

/// Refuse a message whose timestamp is more than 5 minutes from this node's clock.
/// Used for the handshake, which is read as soon as the peer connects.
pub(super) fn check_message_time(msg: &TimestampedMessage) -> crate::error::BlockchainResult<()> {
    if gossip_time(msg.timestamp, unix_now_secs()) != GossipTime::InWindow {
        return Err(crate::error::BlockchainError::Network(
            "Message timestamp out of acceptable range".to_string(),
        ));
    }
    Ok(())
}

/// Network message types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkMessage {
    /// Handshake - announce listen address and capability bitmask
    Handshake {
        listen_addr: String,
        /// Bitmask of CAP_* flags this peer supports. Peers MUST tolerate
        /// unknown bits (forward compatibility). Missing field = 0 (legacy peer).
        #[serde(default)]
        capabilities: u32,
    },
    /// Announce a new block (full block)
    NewBlock { block: Block },
    /// Announce a new block using compact format (BIP 152 style)
    NewCompactBlock { compact_block: sync::CompactBlock },
    /// Announce a new transaction
    NewTransaction { transaction: Transaction },
    // Sync by block number (RequestBlocks) was removed in D3b-5: block numbers do
    // not order a DAG. Catching up uses locator sync on the QUIC sync stream.
    /// Request full blocks by hash (for sync)
    RequestBlocksByHash { hashes: Vec<Hash> },
    /// Request missing parent blocks (for orphan pool)
    RequestMissingParents { hashes: Vec<Hash> },
    /// Send blocks (response to RequestBlocksByHash and RequestMissingParents)
    Blocks { blocks: Vec<Block> },
    /// Ping (keepalive with nonce for latency measurement)
    Ping { nonce: u64 },
    /// Pong (response to ping, echoes back nonce)
    Pong { nonce: u64 },
    /// Peer list request
    RequestPeers,
    /// Peer list response
    Peers { addresses: Vec<String> },
    /// Not sent, and ignored when received: a node that cannot rebuild a compact
    /// block asks for the full one. Kept, with `MissingTransactions`, because nodes
    /// up to testnet33 send it.
    GetMissingTransactions {
        block_hash: Hash,
        short_ids: Vec<[u8; 6]>,
        nonce: u64,
    },
    /// Not sent, and ignored when received
    MissingTransactions {
        block_hash: Hash,
        transactions: Vec<Transaction>,
    },
}

/// Longest a reply on the gossip stream may take to write. Replies can carry blocks,
/// up to `MAX_MESSAGE_SIZE`, so they get longer than a push. Without a limit, a peer
/// that stops reading would hold the stream for good.
pub(super) const REPLY_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Write framed data to a send stream (length-prefixed with frame byte)
pub(super) async fn write_framed(
    send_stream: &mut quinn::SendStream,
    data: &[u8],
) -> Result<(), String> {
    let write = write_frame(send_stream, MSG_FRAME_PLAINTEXT, data);
    tokio::time::timeout(REPLY_WRITE_TIMEOUT, write)
        .await
        .unwrap_or_else(|_| Err(format!("write timed out after {:?}", REPLY_WRITE_TIMEOUT)))
}

/// Longest one gossip write may take, mostly waiting on the peer's flow control, and
/// longest it may wait for its turn before that.
pub(super) const GOSSIP_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Write one frame to a peer's gossip stream. Returns `Ok(false)` when there is
/// no stream for the peer.
///
/// The map is locked only to look the stream up, never during the write: a peer
/// that stops reading must not hold up gossip to every other peer, nor the miner
/// that broadcasts through here. A write that takes longer than
/// `GOSSIP_WRITE_TIMEOUT` is abandoned and the stream dropped, since a frame cut
/// off part way leaves it unreadable. Sync still reaches that peer. A write that
/// waits that long for its turn behind others is skipped and the stream kept: it is
/// busy, not stalled.
pub(super) async fn write_gossip(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    addr: SocketAddr,
    frame_byte: u8,
    data: &[u8],
) -> Result<bool, String> {
    write_gossip_within(streams, addr, frame_byte, data, GOSSIP_WRITE_TIMEOUT).await
}

/// `write_gossip` with the timeout given.
pub(super) async fn write_gossip_within(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    addr: SocketAddr,
    frame_byte: u8,
    data: &[u8],
    timeout: std::time::Duration,
) -> Result<bool, String> {
    let Some(stream) = streams.lock().await.get(&addr).cloned() else {
        return Ok(false);
    };
    let Ok(mut send_stream) = tokio::time::timeout(timeout, stream.lock()).await else {
        return Err(format!(
            "gossip stream busy for {:?}; message not sent",
            timeout
        ));
    };
    let write = write_frame(&mut send_stream, frame_byte, data);
    let result = tokio::time::timeout(timeout, write)
        .await
        .unwrap_or_else(|_| Err(format!("write timed out after {:?}", timeout)));
    drop(send_stream);
    let Err(e) = result else {
        return Ok(true);
    };
    let mut map = streams.lock().await;
    if map.get(&addr).is_some_and(|s| Arc::ptr_eq(s, &stream)) {
        map.remove(&addr);
    }
    Err(format!("{}; gossip stream dropped", e))
}

/// Write one frame to several peers at once. A stalled peer can take up to
/// `GOSSIP_WRITE_TIMEOUT` to give up on; written one after another, every peer
/// after it in the list waited that long too. Results are in `peers` order.
pub(super) async fn write_gossip_to_all(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    peers: &[SocketAddr],
    frame_byte: u8,
    data: &[u8],
) -> Vec<(SocketAddr, Result<bool, String>)> {
    write_gossip_to_all_within(streams, peers, frame_byte, data, GOSSIP_WRITE_TIMEOUT).await
}

pub(super) async fn write_gossip_to_all_within(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    peers: &[SocketAddr],
    frame_byte: u8,
    data: &[u8],
    timeout: std::time::Duration,
) -> Vec<(SocketAddr, Result<bool, String>)> {
    futures::future::join_all(peers.iter().map(|&addr| async move {
        let result = write_gossip_within(streams, addr, frame_byte, data, timeout).await;
        (addr, result)
    }))
    .await
}

/// Whether `connection` is a connection that has not closed. A known peer with no
/// connection has no gossip stream either, which is normal: the known peers can
/// include addresses this node is not connected to, such as a peer's old ports.
/// Only a live connection without a stream is worth a warning (testnet26 logged
/// 16 warnings a block for old addresses, 2026-12-14).
pub(super) fn is_live(connection: Option<&quinn::Connection>) -> bool {
    connection.is_some_and(|c| c.close_reason().is_none())
}

/// Close the connection to each peer in `connected` that had no gossip stream on
/// this check and the one before (`missing`, kept between calls). A write that
/// times out drops the peer's stream (`write_gossip_within`), and a connection
/// takes only its first gossip stream, so nothing replaces it: the peer stays
/// connected and syncs, but gets no blocks or transactions pushed from this node.
/// Node A sent node B none for almost six hours on the testnet (2026-12-13).
/// Closing the connection lets the peer that dialled it dial again
/// (`Node::sync_with_peers`), which sets up new streams. Two checks in a row
/// spare a connection whose stream is still being set up. Returns the peers whose
/// connection was closed.
pub(super) async fn close_gossipless_connections(
    connections: &Mutex<HashMap<SocketAddr, quinn::Connection>>,
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    connected: &[SocketAddr],
    missing: &mut HashSet<SocketAddr>,
) -> Vec<SocketAddr> {
    let now_missing: HashSet<SocketAddr> = {
        let streams = streams.lock().await;
        connected
            .iter()
            .copied()
            .filter(|addr| !streams.contains_key(addr))
            .collect()
    };
    let mut closed = Vec::new();
    for &addr in now_missing.intersection(missing) {
        let connection = connections.lock().await.get(&addr).cloned();
        if let Some(connection) = connection.filter(|c| is_live(Some(c))) {
            warn!(
                "No gossip stream to {} on two checks: closing its connection so it is set up again",
                addr
            );
            connection.close(GOSSIP_LOST_CLOSE.into(), b"gossip stream lost");
            closed.push(addr);
        }
    }
    *missing = now_missing;
    closed
}

/// Resets its stream when dropped before the frame is `whole`.
pub(super) struct FrameInProgress<'a> {
    pub(super) stream: &'a mut quinn::SendStream,
    pub(super) whole: bool,
}

impl Drop for FrameInProgress<'_> {
    fn drop(&mut self) {
        if !self.whole {
            // Fails only if the stream is already closed.
            let _ = self.stream.reset(GOSSIP_LOST_CLOSE.into());
        }
    }
}

/// Write one length-prefixed frame with the given frame byte. If the frame is cut
/// off, by an error, a timeout or a caller that goes away, the stream is reset:
/// whatever is written next would be read as the rest of this frame.
pub(super) async fn write_frame(
    send_stream: &mut quinn::SendStream,
    frame_byte: u8,
    data: &[u8],
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let total_len = 1 + data.len();
    let mut frame = FrameInProgress {
        stream: send_stream,
        whole: false,
    };
    frame
        .stream
        .write_u32(total_len as u32)
        .await
        .map_err(|e| format!("Failed to write length: {}", e))?;
    frame
        .stream
        .write_u8(frame_byte)
        .await
        .map_err(|e| format!("Failed to write frame byte: {}", e))?;
    frame
        .stream
        .write_all(data)
        .await
        .map_err(|e| format!("Failed to write data: {}", e))?;
    frame.whole = true;
    crate::metrics::PEER_TRAFFIC
        .messages_sent
        .fetch_add(1, Ordering::Relaxed);
    Ok(())
}
