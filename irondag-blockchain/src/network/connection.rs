//! One peer connection: its streams, the gossip handshake, registration and teardown.

use super::*;

/// A peer's read buffer starts at this size.
pub(super) const READ_BUF_INITIAL: usize = 8 * 1024;

/// A buffer grown past this by a large message is released before the next read,
/// so one 10 MB message does not pin 10 MB for the life of the connection.
pub(super) const READ_BUF_KEEP: usize = 256 * 1024;

/// Drop a buffer that a large message grew past `READ_BUF_KEEP`.
pub(super) fn release_large_buffer(buffer: &mut Vec<u8>) {
    if buffer.len() > READ_BUF_KEEP {
        *buffer = vec![0u8; READ_BUF_INITIAL];
    }
}

/// A message body is read in steps of this size.
pub(super) const READ_BUF_STEP: usize = 64 * 1024;

/// Read the next `len` bytes into the front of `buffer`. The buffer grows only as the
/// bytes arrive, so a peer that announces a large message and then stops sending holds
/// about what it sent, not the size it announced.
pub(super) async fn read_body<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    len: usize,
) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < len {
        let end = len.min(filled + READ_BUF_STEP);
        if buffer.len() < end {
            buffer.resize(end, 0);
        }
        reader.read_exact(&mut buffer[filled..end]).await?;
        filled = end;
    }
    Ok(())
}

/// Handle a peer connection over QUIC
pub(super) async fn handle_peer(
    send_stream: Arc<Mutex<quinn::SendStream>>,
    recv_stream: quinn::RecvStream,
    addr: SocketAddr,
    ctx: Arc<NetworkContext>,
    // `stable_id` of the connection these streams belong to.
    conn_id: usize,
) {
    // Handler logging disabled to reduce console noise
    // Starts small and grows to the largest message read; see `release_large_buffer`.
    let mut buffer = vec![0u8; READ_BUF_INITIAL];

    // The send_stream is already stored in gossip_streams by the caller
    // Connection stored - logging disabled to reduce console noise

    let mut recv_stream = recv_stream;

    // Debug: Track first message for diagnostic purposes
    let mut first_message = true;

    while *ctx.is_running.read().await {
        release_large_buffer(&mut buffer);
        // One read for the whole wait: a read dropped part way through the length loses
        // the bytes it took, and every later frame is read from the wrong place.
        let len_result = {
            let read = recv_stream.read_u32();
            tokio::pin!(read);
            loop {
                match tokio::time::timeout(IDLE_CHECK_INTERVAL, &mut read).await {
                    Ok(result) => break Some(result),
                    Err(_) if *ctx.is_running.read().await => {}
                    Err(_) => break None,
                }
            }
        };

        let len = match len_result {
            Some(Ok(len)) => len as usize,
            Some(Err(_)) => {
                cleanup_peer_state_on_error(
                    &ctx.peers,
                    &ctx.peer_scores,
                    &ctx.peer_count_atomic,
                    &ctx.connection_types,
                    &ctx.subnet_peer_counts,
                    &ctx.quic_connections,
                    &ctx.gossip_streams,
                    &ctx.peer_advertised_addrs,
                    &ctx.peer_request_peers_time,
                    &ctx.peer_exchange_lists,
                    &ctx.cached_fanout_peers,
                    addr,
                    conn_id,
                )
                .await;
                break;
            }
            None => break,
        };

        // No honest node sends a longer frame, and there is no way to find the next one
        // without reading this one, so the peer is dropped (DoS protection).
        if len > MAX_MESSAGE_SIZE {
            warn!(
                "Message from {} exceeds maximum size: {} bytes, dropping connection",
                addr, len
            );
            cleanup_peer_state_on_error(
                &ctx.peers,
                &ctx.peer_scores,
                &ctx.peer_count_atomic,
                &ctx.connection_types,
                &ctx.subnet_peer_counts,
                &ctx.quic_connections,
                &ctx.gossip_streams,
                &ctx.peer_advertised_addrs,
                &ctx.peer_request_peers_time,
                &ctx.peer_exchange_lists,
                &ctx.cached_fanout_peers,
                addr,
                conn_id,
            )
            .await;
            break;
        }

        // Protocol v2: Read frame byte + payload
        // total_len includes the frame byte, so payload_len = total_len - 1
        // An empty frame or an unknown frame byte counts as a malformed message, like
        // bytes that do not decode: otherwise neither the rate limit nor the
        // peer's score would ever see it.
        if len < 1 {
            warn!("Message from {} too short for frame byte", addr);
            if penalize_and_disconnect_if_banned(
                &ctx,
                addr,
                conn_id,
                PenaltyReason::MalformedMessage,
            )
            .await
            {
                break;
            }
            continue;
        }
        let payload_len = len - 1;

        // The peer announced the frame, so the rest of it must follow: a peer that stops
        // part way would keep the buffer.
        let body = async {
            let frame = recv_stream.read_u8().await.map_err(|e| e.to_string())?;
            read_body(&mut recv_stream, &mut buffer, payload_len)
                .await
                .map_err(|e| e.to_string())?;
            Ok(frame)
        };
        let read_result = tokio::time::timeout(MESSAGE_BODY_TIMEOUT, body)
            .await
            .unwrap_or_else(|_| Err("the rest of a message did not arrive in time".to_string()));

        // Read message data
        match read_result {
            Ok(frame_byte) => {
                if first_message {
                    info!(
                        "[FRAME DEBUG] First message from {}: len={}, frame_byte=0x{:02x}",
                        addr, len, frame_byte
                    );
                    first_message = false;
                }
                // VULN-007: Only rate-limit known peers. A peer with a registered QUIC
                // connection proved its ML-DSA identity on connect (D5-2).
                let is_known = ctx.peers.read().await.contains(&addr);
                if !is_known {
                    let has_quic_connection = ctx.quic_connections.lock().await.contains_key(&addr);
                    if has_quic_connection {
                        info!(
                            "Auto-registering peer {} with an authenticated connection",
                            addr
                        );
                        ctx.peers.write().await.insert(addr);
                        ctx.peer_scores
                            .write()
                            .await
                            .entry(addr)
                            .or_insert_with(PeerScore::default);
                        ctx.peer_count_atomic
                            .fetch_add(1, std::sync::atomic::Ordering::Release);
                    } else {
                        warn!(
                            "Message from unknown peer {} (no authenticated connection), rejecting",
                            addr
                        );
                        continue; // Drop message from unknown peer
                    }
                }

                // Nothing from a banned peer is decoded, and it is disconnected
                if is_peer_banned(&*ctx.peer_scores.read().await, &addr) {
                    drop_peer(&ctx, addr, conn_id).await;
                    warn!("Disconnected banned peer {}", addr);
                    break;
                }

                // Process message based on frame byte
                let message_bytes = match frame_byte {
                    MSG_FRAME_PLAINTEXT => &buffer[..payload_len],
                    unknown => {
                        // Nodes send only plaintext frames, so no honest peer sends
                        // another kind.
                        warn!("Unknown message frame byte 0x{:02x} from {}", unknown, addr);
                        if penalize_and_disconnect_if_banned(
                            &ctx,
                            addr,
                            conn_id,
                            PenaltyReason::MalformedMessage,
                        )
                        .await
                        {
                            break;
                        }
                        continue;
                    }
                };

                if let Ok(authenticated) = bincode::deserialize::<TimestampedMessage>(message_bytes)
                {
                    crate::metrics::PEER_TRAFFIC
                        .messages_received
                        .fetch_add(1, Ordering::Relaxed);
                    if let NetworkMessage::Handshake { capabilities, .. } = &authenticated.message {
                        if let Err(reason) = admit_handshake(&ctx, addr, *capabilities).await {
                            warn!("Disconnecting peer {}: {}", addr, reason);
                            drop_peer(&ctx, addr, conn_id).await;
                            break;
                        }
                    }
                    // BPR-005: rate limit before processing. A gossiped transaction
                    // takes from its own budget and is dropped, not banned, past it.
                    if !admit_message(
                        &mut *ctx.peer_scores.write().await,
                        &addr,
                        &authenticated.message,
                        Instant::now(),
                    ) {
                        debug!("Rate limit triggered for peer {}", addr);
                        continue; // Drop message and wait for next
                    }
                    let current_time = unix_now_secs();
                    match gossip_time(authenticated.timestamp, current_time) {
                        GossipTime::InWindow => {}
                        GossipTime::Stale => {
                            debug!(
                                "Dropping a message from {} sent {}s ago",
                                addr,
                                current_time - authenticated.timestamp
                            );
                            continue;
                        }
                        GossipTime::Ahead => {
                            warn!(
                                "Message from {} is {}s ahead of this node's clock",
                                addr,
                                authenticated.timestamp - current_time
                            );
                            // BPR-008: Penalize peer for invalid message (may result in ban)
                            if penalize_and_disconnect_if_banned(
                                &ctx,
                                addr,
                                conn_id,
                                PenaltyReason::InvalidMessage,
                            )
                            .await
                            {
                                break;
                            }
                            continue;
                        }
                    }

                    // Clock drift reputation docking (P2P Hardening Priority 1)
                    {
                        let drift_secs = authenticated.timestamp.abs_diff(current_time);
                        if let Some(penalty) =
                            clock_drift_penalty(authenticated.timestamp, current_time)
                        {
                            let mut scores = ctx.peer_scores.write().await;
                            if let Some(score) = scores.get_mut(&addr) {
                                // Rate-limit clock drift penalties to once per 60-second window
                                let should_apply = score
                                    .last_clock_drift_check
                                    .is_none_or(|last| last.elapsed().as_secs() >= 60);

                                if should_apply {
                                    score.clock_drift_penalties += penalty;
                                    score.last_clock_drift_check = Some(Instant::now());

                                    if score.clock_drift_penalties >= 50.0
                                        && (score.clock_drift_penalties - penalty) < 50.0
                                    {
                                        // First time crossing threshold — log with both timestamps
                                        warn!("Peer {} clock drift {}s (peer_time={}, local_time={}) — consider NTP synchronization",
                                            addr, drift_secs, authenticated.timestamp, current_time);
                                    }
                                }
                            }
                            drop(scores);
                        }
                    }

                    // Process the verified message (this may need to write responses)
                    let mining_manager = ctx.mining_manager.as_ref().and_then(Weak::upgrade);
                    if let Err(e) = process_message_with_arc(
                        authenticated.message,
                        &ctx.blockchain,
                        &ctx.peers,
                        &send_stream,
                        addr,
                        &ctx.orphan_pool,
                        mining_manager.as_ref(),
                        &ctx.gossip_streams,
                        ctx.peer_connect_tx.as_ref(),
                        ctx.listen_addr,
                        ctx.max_peers,
                        &ctx.tx_seen,
                        &ctx.block_seen,
                        &ctx.peer_scores,
                        &ctx.partition_detected,
                        &ctx.partition_start,
                        &ctx.last_block_received,
                        &ctx.local_tip_height,
                        &ctx.peer_advertised_addrs,
                        &ctx.peer_request_peers_time,
                        &ctx.peer_exchange_lists,
                        &ctx.peers_asked,
                        &ctx.sync_wanted,
                        &ctx.tx_relay,
                        &ctx.block_requests,
                        &ctx.forks,
                    )
                    .await
                    {
                        warn!("Error processing message from {}: {}", addr, e);
                    } else {
                        let mut wrong_rules = false;
                        if let Some(s) = ctx.peer_scores.write().await.get_mut(&addr) {
                            s.last_seen = Instant::now();
                            s.success_count = s.success_count.saturating_add(1);
                            wrong_rules = s.wrong_rules;
                        }
                        if wrong_rules {
                            warn!(
                                "Disconnecting peer {}: it follows other consensus rules",
                                addr
                            );
                            drop_peer(&ctx, addr, conn_id).await;
                            break;
                        }
                    }
                } else {
                    // Reject unsigned messages - signature verification is mandatory
                    warn!("Rejected unsigned/invalid message from {} - all P2P messages must be signed", addr);
                    // BPR-008: Penalize peer for invalid message (may result in ban)
                    if penalize_and_disconnect_if_banned(
                        &ctx,
                        addr,
                        conn_id,
                        PenaltyReason::MalformedMessage,
                    )
                    .await
                    {
                        break;
                    }
                }
            }
            Err(e) => {
                warn!("Error reading from {}: {}", addr, e);
                cleanup_peer_state_on_error(
                    &ctx.peers,
                    &ctx.peer_scores,
                    &ctx.peer_count_atomic,
                    &ctx.connection_types,
                    &ctx.subnet_peer_counts,
                    &ctx.quic_connections,
                    &ctx.gossip_streams,
                    &ctx.peer_advertised_addrs,
                    &ctx.peer_request_peers_time,
                    &ctx.peer_exchange_lists,
                    &ctx.cached_fanout_peers,
                    addr,
                    conn_id,
                )
                .await;
                break;
            }
        }
    }
}

/// Handle incoming streams opened by the peer
/// This handles sync streams (type 0x02) and potentially other stream types
/// Handle all streams for a QUIC connection (gossip, sync)
/// This is the single entry point for all streams on a connection to avoid race conditions.
pub(super) async fn handle_connection_streams(
    connection: quinn::Connection,
    peer_addr: SocketAddr,
    ctx: Arc<NetworkContext>,
) {
    use std::sync::atomic::Ordering;
    let conn_id = connection.stable_id();

    debug!("Starting connection stream handler for {}", peer_addr);

    // Track whether we've completed the gossip handshake
    let gossip_handshake_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Block replies this connection may have in flight (`sync_reply_slot`).
    let sync_reply_slots = Arc::new(tokio::sync::Semaphore::new(SYNC_REPLIES_PER_PEER));

    loop {
        // Accept incoming bidirectional streams
        match connection.accept_bi().await {
            Ok((mut send_stream, mut recv_stream)) => {
                // Read stream type byte
                let mut stream_type = [0u8; 1];
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    recv_stream.read_exact(&mut stream_type),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        match stream_type[0] {
                            STREAM_TYPE_GOSSIP => {
                                debug!("Received gossip stream from {}", peer_addr);

                                // Only process the first gossip stream
                                if gossip_handshake_done.load(Ordering::Relaxed) {
                                    warn!("Duplicate gossip stream from {}, ignoring", peer_addr);
                                    continue;
                                }

                                // Process gossip handshake inline
                                match process_gossip_handshake(
                                    send_stream,
                                    recv_stream,
                                    peer_addr,
                                    &ctx,
                                )
                                .await
                                {
                                    Ok((gossip_send, gossip_recv)) => {
                                        // Mark handshake as done
                                        gossip_handshake_done.store(true, Ordering::Relaxed);

                                        // Spawn handle_peer for gossip message processing
                                        let ctx_clone = ctx.clone();
                                        tokio::spawn(async move {
                                            handle_peer(
                                                gossip_send,
                                                gossip_recv,
                                                peer_addr,
                                                ctx_clone,
                                                conn_id,
                                            )
                                            .await;
                                        });
                                    }
                                    Err(e) => {
                                        warn!("Gossip handshake failed for {}: {}", peer_addr, e);
                                        // Clean up peer state
                                        cleanup_peer_state_on_error(
                                            &ctx.peers,
                                            &ctx.peer_scores,
                                            &ctx.peer_count_atomic,
                                            &ctx.connection_types,
                                            &ctx.subnet_peer_counts,
                                            &ctx.quic_connections,
                                            &ctx.gossip_streams,
                                            &ctx.peer_advertised_addrs,
                                            &ctx.peer_request_peers_time,
                                            &ctx.peer_exchange_lists,
                                            &ctx.cached_fanout_peers,
                                            peer_addr,
                                            conn_id,
                                        )
                                        .await;
                                        return;
                                    }
                                }
                            }
                            STREAM_TYPE_SYNC => {
                                debug!("Received sync stream from {}", peer_addr);
                                // Counts toward the message limit, like gossip.
                                let admitted = check_peer_rate_limit(
                                    &mut *ctx.peer_scores.write().await,
                                    &peer_addr,
                                );
                                if !admitted {
                                    drop_peer(&ctx, peer_addr, conn_id).await;
                                    warn!("Disconnected banned peer {}", peer_addr);
                                    return;
                                }
                                // Handle sync request in a spawned task
                                let blockchain_clone = ctx.blockchain.clone();
                                let peer_addr_clone = peer_addr;
                                let connection_slots = sync_reply_slots.clone();
                                let node_slots = ctx.sync_reply_slots.clone();
                                tokio::spawn(async move {
                                    let served = tokio::time::timeout(
                                        SYNC_SERVE_TIMEOUT,
                                        handle_sync_stream(
                                            &mut send_stream,
                                            &mut recv_stream,
                                            peer_addr_clone,
                                            blockchain_clone,
                                            &connection_slots,
                                            &node_slots,
                                        ),
                                    )
                                    .await;
                                    match served {
                                        Ok(Ok(())) => {}
                                        Ok(Err(e)) => warn!(
                                            "Sync stream handling failed for {}: {}",
                                            peer_addr_clone, e
                                        ),
                                        Err(_) => warn!(
                                            "Sync request from {} took too long, dropped",
                                            peer_addr_clone
                                        ),
                                    }
                                });
                            }
                            _ => {
                                warn!(
                                    "Unknown stream type 0x{:02x} from {}",
                                    stream_type[0], peer_addr
                                );
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        debug!("Failed to read stream type from {}: {}", peer_addr, e);
                    }
                    Err(_) => {
                        debug!("Timeout reading stream type from {}", peer_addr);
                    }
                }
            }
            Err(e) => {
                debug!("Connection closed or error for {}: {}", peer_addr, e);
                break;
            }
        }
    }

    // `handle_peer` clears the state of a peer that finished the gossip handshake
    // when it disconnects. One that never did, such as a peer that authenticated and
    // closed, would otherwise keep its entries, and an inbound place, until a
    // restart. A newer connection to the same address keeps its own (`drop_peer`).
    if !gossip_handshake_done.load(Ordering::Relaxed) {
        drop_peer(&ctx, peer_addr, conn_id).await;
    }

    debug!("Connection stream handler exiting for {}", peer_addr);
}

/// Process gossip handshake for an incoming stream
pub(super) async fn process_gossip_handshake(
    send_stream: quinn::SendStream,
    recv_stream: quinn::RecvStream,
    peer_addr: SocketAddr,
    ctx: &NetworkContext,
) -> Result<(GossipStream, quinn::RecvStream), String> {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // We need mut references for reading/writing
    let mut send_stream = send_stream;
    let mut recv_stream = recv_stream;

    // Read handshake from the peer (they sent it when they opened the stream)
    // Protocol v2: [4-byte len][1-byte frame][payload]
    let handshake_len =
        match tokio::time::timeout(Duration::from_secs(10), recv_stream.read_u32()).await {
            Ok(Ok(len)) => len as usize,
            Ok(Err(e)) => return Err(format!("Failed to read handshake length: {}", e)),
            Err(_) => return Err("Timeout reading handshake length".to_string()),
        };

    // Protocol v2: len includes frame byte, so payload_len = len - 1
    if handshake_len < 1 {
        return Err("Handshake too short for frame byte".to_string());
    }
    if handshake_len > MAX_HANDSHAKE_SIZE {
        return Err(format!("handshake of {} bytes is too large", handshake_len));
    }
    let handshake_payload_len = handshake_len - 1;

    // Read frame byte and handshake data
    let mut handshake_frame_buf = [0u8; 1];
    if let Err(_) = tokio::time::timeout(
        Duration::from_secs(10),
        recv_stream.read_exact(&mut handshake_frame_buf),
    )
    .await
    {
        return Err("Timeout reading handshake frame byte".to_string());
    }

    // Verify frame byte is plaintext (0x00) for handshake
    if handshake_frame_buf[0] != MSG_FRAME_PLAINTEXT {
        warn!(
            "Unexpected handshake frame byte 0x{:02x} from {}",
            handshake_frame_buf[0], peer_addr
        );
        // Continue anyway - might be a future protocol version
    }

    // Read handshake payload data
    let mut handshake_buf = vec![0u8; handshake_payload_len];
    match tokio::time::timeout(
        Duration::from_secs(10),
        recv_stream.read_exact(&mut handshake_buf),
    )
    .await
    {
        Ok(Ok(_)) => {
            // Deserialize and verify handshake
            match bincode::deserialize::<TimestampedMessage>(&handshake_buf) {
                Ok(auth_msg) => {
                    debug!("Received handshake from inbound peer {}", peer_addr);

                    check_message_time(&auth_msg)
                        .map_err(|e| format!("Handshake refused: {}", e))?;
                    // Anything else first would skip the capability check
                    let NetworkMessage::Handshake {
                        listen_addr: peer_listen_addr,
                        capabilities: peer_caps,
                    } = auth_msg.message
                    else {
                        return Err("the first message is not a handshake".to_string());
                    };
                    // Reject peers that cannot validate IronDAG blocks
                    admit_handshake(ctx, peer_addr, peer_caps)
                        .await
                        .map_err(|reason| format!("Peer {} rejected: {}", peer_addr, reason))?;
                    debug!(
                        "Peer {} advertises address: {}, capabilities: {:#010x}",
                        peer_addr, peer_listen_addr, peer_caps
                    );
                    ctx.peer_advertised_addrs
                        .write()
                        .await
                        .insert(peer_addr, peer_listen_addr);
                }
                Err(e) => return Err(format!("Failed to deserialize handshake: {}", e)),
            }
        }
        Ok(Err(e)) => return Err(format!("Failed to read handshake: {}", e)),
        Err(_) => return Err("Timeout reading handshake".to_string()),
    }

    // Send our handshake response
    let handshake = NetworkMessage::Handshake {
        listen_addr: ctx.listen_addr.to_string(),
        capabilities: local_capabilities(&ctx.forks),
    };

    let auth_msg = timestamped(handshake);
    let handshake_data = bincode::serialize(&auth_msg)
        .map_err(|e| format!("Failed to serialize handshake: {}", e))?;

    // Protocol v2: [4-byte len][1-byte frame][payload]
    let mut response = Vec::with_capacity(4 + 1 + handshake_data.len());
    response.extend_from_slice(&((1 + handshake_data.len()) as u32).to_be_bytes());
    response.push(MSG_FRAME_PLAINTEXT);
    response.extend_from_slice(&handshake_data);

    if let Err(e) =
        tokio::time::timeout(Duration::from_secs(10), send_stream.write_all(&response)).await
    {
        return Err(format!("Failed to send handshake response: {}", e));
    }
    if let Err(e) = send_stream.flush().await {
        return Err(format!("Failed to flush handshake response: {}", e));
    }

    debug!("Sent handshake response to {}", peer_addr);

    // Wrap send stream for storage
    let gossip_stream: GossipStream = Arc::new(Mutex::new(send_stream));

    // Store the gossip stream
    ctx.gossip_streams
        .lock()
        .await
        .insert(peer_addr, gossip_stream.clone());

    Ok((gossip_stream, recv_stream))
}

/// Close code for a connection dropped because another connection to the same
/// peer is kept.
pub(super) const DUPLICATE_CONNECTION_CLOSE: u32 = 2;

/// QUIC close code for a peer banned while connected (N-7).
pub(super) const BANNED_PEER_CLOSE: u32 = 3;

/// QUIC close code sent to every peer when this node shuts down.
pub(super) const SHUTDOWN_CLOSE: u32 = 4;

/// QUIC close code for a connection that lost its gossip stream
/// (`close_gossipless_connections`).
pub(super) const GOSSIP_LOST_CLOSE: u32 = 6;

/// QUIC close code for a peer this node dropped: evicted, banned, refused at the
/// handshake, or after an error on its gossip stream.
pub(super) const PEER_DROPPED_CLOSE: u32 = 7;

/// QUIC close code for a connection whose peer proved this node's own node ID.
pub(super) const SELF_CONNECTION_CLOSE: u32 = 8;

/// QUIC close code for an inbound connection from an address that already has
/// `MAX_CONNECTIONS_PER_IP` connections.
pub(super) const IP_FULL_CLOSE: u32 = 9;

/// Of two live connections to one peer, whether to keep the new one. Both nodes
/// must keep the same connection, or each closes the one the other kept and both
/// are lost.
///
/// - The same node dialled both: keep the new one. The peer restarted or redialled,
///   and the old connection is stale; it may not have timed out yet.
/// - Each node dialled one (both dialled at once): keep the one dialled by the
///   lower node ID. Each side sees the same two IDs, so each keeps the same one.
pub(super) fn keep_new_connection(
    own: &crate::quic_transport::NodeId,
    peer: &crate::quic_transport::NodeId,
    new_outbound: bool,
    existing_outbound: bool,
) -> bool {
    if new_outbound == existing_outbound {
        return true;
    }
    if new_outbound {
        own < peer
    } else {
        peer < own
    }
}

/// What `register_connection` did with a new connection.
pub(super) enum Registration {
    /// No connection to the peer was recorded: this one is.
    New,
    /// It took the place of a recorded connection, which is returned if it was still
    /// open (the caller closes it). The peer is already counted.
    Replaced(Option<quinn::Connection>),
    /// An open connection to the peer, returned, is kept instead (the caller closes
    /// this one).
    Refused(quinn::Connection),
}

/// How long a refused connection's peer gets to show that the kept connection is
/// stale (`probe_kept_connection`).
pub(super) const STALE_PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// A peer that restarts dials again while this node still holds the connection to
/// its old process, which looks open until the idle timeout. When
/// `keep_new_connection` keeps that old connection, send a datagram on it. The
/// peer's new process answers a connection it does not know with a stateless reset
/// (its reset key survives restarts, `quic_transport::stateless_reset_key`), so a
/// stale connection closes within a round trip, and the peer, whose own dial was
/// just refused, is redialled. On a live connection the datagram is ignored.
pub(super) fn probe_kept_connection(
    kept: quinn::Connection,
    addr: SocketAddr,
    redial: Option<mpsc::Sender<SocketAddr>>,
) {
    if kept.send_datagram(vec![0u8; 64].into()).is_err() {
        return;
    }
    tokio::spawn(async move {
        if tokio::time::timeout(STALE_PROBE_WAIT, kept.closed())
            .await
            .is_ok()
        {
            info!("Kept connection to {} was stale; redialling the peer", addr);
            if let Some(tx) = redial {
                let _ = tx.send(addr).await;
            }
        }
    });
}

/// Record an authenticated connection to `addr` and its direction, keeping one
/// connection per peer (`keep_new_connection`). The check and the writes happen
/// under the connection map's lock, so two connections that finish authenticating
/// at the same moment cannot both be kept, and the direction read for the
/// recorded connection is never stale.
pub(super) async fn register_connection(
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    addr: SocketAddr,
    connection: &quinn::Connection,
    outbound: bool,
    own: &crate::quic_transport::NodeId,
    peer: &crate::quic_transport::NodeId,
) -> Registration {
    let mut connections = quic_connections.lock().await;
    let registration = match connections.get(&addr) {
        None => Registration::New,
        Some(existing) if existing.stable_id() == connection.stable_id() => Registration::New,
        Some(existing) if existing.close_reason().is_some() => Registration::Replaced(None),
        Some(existing) => {
            let existing_outbound =
                connection_types.read().await.get(&addr) == Some(&ConnectionType::Outbound);
            if keep_new_connection(own, peer, outbound, existing_outbound) {
                Registration::Replaced(Some(existing.clone()))
            } else {
                return Registration::Refused(existing.clone());
            }
        }
    };
    connections.insert(addr, connection.clone());
    let direction = if outbound {
        ConnectionType::Outbound
    } else {
        ConnectionType::Inbound
    };
    connection_types.write().await.insert(addr, direction);
    registration
}

/// Undo `register_connection` for a connection refused afterwards, if it is still
/// the one recorded.
pub(super) async fn unregister_connection(
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    addr: SocketAddr,
    connection: &quinn::Connection,
) {
    let mut connections = quic_connections.lock().await;
    if connections
        .get(&addr)
        .is_some_and(|c| c.stable_id() == connection.stable_id())
    {
        connections.remove(&addr);
        connection_types.write().await.remove(&addr);
    }
}

/// Whether another connection to `addr` has taken this one's place. Its peer
/// state then belongs to that connection and must be left alone.
pub(super) async fn connection_replaced(
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    addr: SocketAddr,
    connection: &quinn::Connection,
) -> bool {
    quic_connections
        .lock()
        .await
        .get(&addr)
        .is_some_and(|c| c.stable_id() != connection.stable_id())
}

/// Penalize a peer for a bad message and, if that bans it, disconnect it. Returns
/// whether the peer is banned. The score lock is released before the disconnect,
/// which takes it again: holding it there made the task wait on itself, and with
/// the lock held forever every block broadcast waited too (the testnet stall of
/// 2026-12-09).
pub(super) async fn penalize_and_disconnect_if_banned(
    ctx: &NetworkContext,
    addr: SocketAddr,
    conn_id: usize,
    reason: PenaltyReason,
) -> bool {
    let banned = {
        let mut scores = ctx.peer_scores.write().await;
        penalize_peer(&mut scores, &addr, reason);
        scores.get(&addr).is_some_and(|score| score.is_banned())
    };
    if banned {
        drop_peer(ctx, addr, conn_id).await;
        warn!("Disconnected banned peer {}", addr);
    }
    banned
}

/// Close a peer's connection and clear its state (`cleanup_peer_state_on_error`).
pub(super) async fn drop_peer(ctx: &NetworkContext, addr: SocketAddr, conn_id: usize) {
    cleanup_peer_state_on_error(
        &ctx.peers,
        &ctx.peer_scores,
        &ctx.peer_count_atomic,
        &ctx.connection_types,
        &ctx.subnet_peer_counts,
        &ctx.quic_connections,
        &ctx.gossip_streams,
        &ctx.peer_advertised_addrs,
        &ctx.peer_request_peers_time,
        &ctx.peer_exchange_lists,
        &ctx.cached_fanout_peers,
        addr,
        conn_id,
    )
    .await;
}

/// Cleanup peer state on error
/// Returns true if the peer was present and cleaned up, false otherwise
pub(super) async fn cleanup_peer_state_on_error(
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    peer_count_atomic: &Arc<AtomicUsize>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    subnet_peer_counts: &Arc<RwLock<HashMap<[u8; 2], usize>>>,
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_advertised_addrs: &Arc<RwLock<HashMap<SocketAddr, String>>>,
    peer_request_peers_time: &Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    peer_exchange_lists: &Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    cached_fanout_peers: &Arc<RwLock<Option<(Instant, Vec<SocketAddr>)>>>,
    peer_addr: SocketAddr,
    conn_id: usize,
) -> bool {
    use std::sync::atomic::Ordering;

    // A connection that another one to the same peer replaced (`register_connection`)
    // must not clear the state that now belongs to its replacement. Checked and
    // removed under one lock, so a replacement recorded in between keeps its entry.
    {
        let mut connections = quic_connections.lock().await;
        if connections
            .get(&peer_addr)
            .is_some_and(|c| c.stable_id() != conn_id)
        {
            debug!(
                "Not clearing {}: its state belongs to a newer connection",
                peer_addr
            );
            return false;
        }
        // Left open, the connection would go on serving a peer no limit counts.
        if let Some(connection) = connections.remove(&peer_addr) {
            connection.close(PEER_DROPPED_CLOSE.into(), b"dropped");
        }
    }

    let was_present = peers.write().await.remove(&peer_addr);
    peer_scores.write().await.remove(&peer_addr);
    if was_present {
        let prev = peer_count_atomic.load(Ordering::Relaxed);
        if prev > 0 {
            peer_count_atomic.fetch_sub(1, Ordering::Relaxed);
        }
    }
    connection_types.write().await.remove(&peer_addr);
    gossip_streams.lock().await.remove(&peer_addr);
    peer_advertised_addrs.write().await.remove(&peer_addr);
    peer_request_peers_time.write().await.remove(&peer_addr);
    peer_exchange_lists.write().await.remove(&peer_addr);
    // An evicted peer's place was already given back (`evict_lowest_peer`).
    if let Some(prefix) = subnet_prefix_16(&peer_addr).filter(|_| was_present) {
        let mut subnet_counts = subnet_peer_counts.write().await;
        if let Some(count) = subnet_counts.get_mut(&prefix) {
            *count = count.saturating_sub(1);
        }
    }
    // Invalidate fanout cache since peer list changed
    *cached_fanout_peers.write().await = None;
    was_present
}
