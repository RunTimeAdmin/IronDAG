use super::*;

/// Two nodes that dial each other at once see the same two connections from
/// opposite ends. Whichever order each side records them in, both must keep the
/// same one, or each closes the one the other kept.
#[test]
fn both_ends_keep_the_same_connection() {
    let (low, high) = (crate::types::Hash([1; 32]), crate::types::Hash([2; 32]));
    // The connection dialled by `low` is outbound on `low` and inbound on `high`.
    // Each call: (own, peer, new is outbound, existing is outbound), and whether
    // the connection kept is the one `low` dialled.
    let views = [
        // On low: its dial arrives second, or the peer's does.
        (low, high, true, false, true),
        (low, high, false, true, false),
        // On high: low's dial (inbound) arrives second, or its own does.
        (high, low, false, true, true),
        (high, low, true, false, false),
    ];
    for (own, peer, new_outbound, existing_outbound, new_is_lows) in views {
        let keep_new = keep_new_connection(&own, &peer, new_outbound, existing_outbound);
        let kept_is_lows = if keep_new { new_is_lows } else { !new_is_lows };
        assert!(kept_is_lows, "own {own:?}, new outbound {new_outbound}");
    }
    // The same node dialled both: the peer reconnected, so the new one is kept.
    for outbound in [true, false] {
        assert!(keep_new_connection(&low, &high, outbound, outbound));
        assert!(keep_new_connection(&high, &low, outbound, outbound));
    }
}

/// A peer banned for bad messages is disconnected without deadlocking (testnet
/// stall, 2026-12-09): the handler held the peer scores lock while the
/// disconnect took it again, so the task waited on itself, the lock stayed
/// taken and every block broadcast waited behind it. Now the ban returns, the
/// peer is gone and the lock is free.
#[tokio::test]
async fn test_banning_a_peer_for_bad_messages_frees_the_scores_lock() {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
    let ctx = network.ctx.clone();
    let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
    ctx.peers.write().await.insert(peer);
    ctx.peer_count_atomic.store(1, Ordering::Relaxed);

    for n in 1..=MAX_INVALID_MESSAGES {
        let banned = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            penalize_and_disconnect_if_banned(&ctx, peer, 0, PenaltyReason::InvalidMessage),
        )
        .await
        .expect("penalizing a peer must not deadlock");
        assert_eq!(banned, n == MAX_INVALID_MESSAGES, "message {}", n);
    }
    assert!(!ctx.peers.read().await.contains(&peer));
    assert_eq!(ctx.peer_count_atomic.load(Ordering::Relaxed), 0);
    assert!(ctx.peer_scores.try_write().is_ok());
    assert!(is_peer_banned(&*ctx.peer_scores.read().await, &peer));
}

/// A peer that stops reading cannot hold gossip up (testnet stall, 2026-12-07):
/// the map stays free while the write waits, the write gives up after its
/// timeout, and that peer's stream is dropped. A peer with no stream is `Ok(false)`.
#[tokio::test]
async fn test_gossip_to_a_peer_that_stops_reading_gives_up() {
    crate::quic_transport::init_crypto_provider();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let peer = listener.local_addr().unwrap();
    let connecting = dialer
        .connect_with(
            crate::quic_transport::get_or_init_client_config(),
            peer,
            "irondag",
        )
        .unwrap();
    let accepting = async { listener.accept().await.unwrap().await };
    let (dialed, _accepted) = tokio::join!(connecting, accepting);
    // The listener never accepts or reads the stream, so its window fills.
    let (send, _recv) = dialed.unwrap().open_bi().await.unwrap();

    let streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>> = Arc::new(Mutex::new(
        HashMap::from([(peer, Arc::new(Mutex::new(send)))]),
    ));
    let big = vec![0u8; 16 * 1024 * 1024];
    let write = tokio::spawn({
        let streams = streams.clone();
        async move {
            write_gossip_within(
                &streams,
                peer,
                MSG_FRAME_PLAINTEXT,
                &big,
                std::time::Duration::from_millis(500),
            )
            .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        streams.try_lock().is_ok(),
        "the map must not be locked during a write"
    );

    let result = tokio::time::timeout(std::time::Duration::from_secs(10), write)
        .await
        .expect("the write must give up")
        .unwrap();
    assert!(result.unwrap_err().contains("timed out"));
    assert!(!streams.lock().await.contains_key(&peer));

    let unknown: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        write_gossip(&streams, unknown, MSG_FRAME_PLAINTEXT, b"x").await,
        Ok(false)
    );
}

/// A connection whose accepting side reads nothing until told to, with a gossip
/// stream to it in the map. Returns the map, the peer, its side and both endpoints.
async fn gossip_stream_to_a_silent_peer() -> (
    Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    SocketAddr,
    quinn::Connection,
    [quinn::Endpoint; 2],
) {
    let (dialed, accepted, endpoints) = connected_pair().await;
    let peer = dialed.remote_address();
    let (send, _recv) = dialed.open_bi().await.unwrap();
    let streams = Arc::new(Mutex::new(HashMap::from([(
        peer,
        Arc::new(Mutex::new(send)),
    )])));
    (streams, peer, accepted, endpoints)
}

/// Both ends of one connection, the dialler's first, and their endpoints.
async fn connected_pair() -> (quinn::Connection, quinn::Connection, [quinn::Endpoint; 2]) {
    crate::quic_transport::init_crypto_provider();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let peer = listener.local_addr().unwrap();
    let connecting = dialer
        .connect_with(
            crate::quic_transport::get_or_init_client_config(),
            peer,
            "irondag",
        )
        .unwrap();
    let accepting = async { listener.accept().await.unwrap().await.unwrap() };
    let (dialed, accepted) = tokio::join!(connecting, accepting);
    (dialed.unwrap(), accepted, [dialer, listener])
}

/// A node with one peer, `peer`, connected by `connection`.
async fn node_with_peer(peer: SocketAddr, connection: &quinn::Connection) -> Arc<NetworkContext> {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone();
    ctx.peers.write().await.insert(peer);
    ctx.peer_count_atomic.store(1, Ordering::Relaxed);
    ctx.quic_connections
        .lock()
        .await
        .insert(peer, connection.clone());
    ctx
}

/// An evicted peer is disconnected: left connected, its next message registered
/// it again, past the peer limit. Clearing up after the closed connection does not
/// free its subnet place a second time.
#[tokio::test]
async fn test_an_evicted_peer_is_disconnected() {
    let (_dialed, accepted, _endpoints) = connected_pair().await;
    let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
    let ctx = node_with_peer(peer, &accepted).await;
    let subnet = subnet_prefix_16(&peer).expect("counted by subnet");
    ctx.subnet_peer_counts.write().await.insert(subnet, 2);
    let evicted = evict_lowest_peer(
        &ctx.peers,
        &ctx.gossip_streams,
        &ctx.peer_scores,
        &ctx.peer_count_atomic,
        &ctx.connection_types,
        &ctx.subnet_peer_counts,
        &ctx.quic_connections,
    )
    .await;
    assert_eq!(evicted, Some(peer));
    assert!(accepted.close_reason().is_some());

    drop_peer(&ctx, peer, accepted.stable_id()).await;
    assert_eq!(ctx.subnet_peer_counts.read().await.get(&subnet), Some(&1));
}

/// Inbound connections cannot push out a peer this node dialled, whatever its score.
#[tokio::test]
async fn test_a_dialled_peer_is_not_evicted() {
    let (_dialed, accepted, _endpoints) = connected_pair().await;
    let dialled: SocketAddr = "10.0.0.7:30481".parse().unwrap();
    let inbound: SocketAddr = "10.0.0.8:30481".parse().unwrap();
    let ctx = node_with_peer(dialled, &accepted).await;
    ctx.peers.write().await.insert(inbound);
    ctx.connection_types.write().await.extend([
        (dialled, ConnectionType::Outbound),
        (inbound, ConnectionType::Inbound),
    ]);
    let bad = PeerScore {
        failure_count: 100,
        ..Default::default()
    };
    ctx.peer_scores.write().await.insert(dialled, bad);
    for evicted in [Some(inbound), None] {
        let got = evict_lowest_peer(
            &ctx.peers,
            &ctx.gossip_streams,
            &ctx.peer_scores,
            &ctx.peer_count_atomic,
            &ctx.connection_types,
            &ctx.subnet_peer_counts,
            &ctx.quic_connections,
        )
        .await;
        assert_eq!(got, evicted);
    }
}

/// A node reading `peer`'s gossip stream, and the peer's ends of that stream.
async fn node_reading_a_peer(
    peer: SocketAddr,
) -> (
    Arc<NetworkContext>,
    quinn::SendStream,
    quinn::RecvStream,
    [quinn::Endpoint; 2],
) {
    let (dialed, accepted, endpoints) = connected_pair().await;
    let ctx = node_with_peer(peer, &accepted).await;
    *ctx.is_running.write().await = true;
    let (mut send, recv) = dialed.open_bi().await.unwrap();
    send.write_all(&[STREAM_TYPE_GOSSIP]).await.unwrap();
    let (node_send, mut node_recv) = accepted.accept_bi().await.unwrap();
    assert_eq!(node_recv.read_u8().await.unwrap(), STREAM_TYPE_GOSSIP);
    tokio::spawn(handle_peer(
        Arc::new(Mutex::new(node_send)),
        node_recv,
        peer,
        ctx.clone(),
        accepted.stable_id(),
    ));
    (ctx, send, recv, endpoints)
}

/// A message whose length arrives in two parts, with a pause between them longer
/// than the reader's idle check, is still read from its start.
#[tokio::test]
async fn test_a_pause_inside_a_length_does_not_lose_the_frame() {
    let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
    let (_ctx, mut send, mut recv, _endpoints) = node_reading_a_peer(peer).await;
    let ping = bincode::serialize(&timestamped(NetworkMessage::Ping { nonce: 7 })).unwrap();
    let length = (ping.len() as u32 + 1).to_be_bytes();

    send.write_all(&length[..2]).await.unwrap();
    tokio::time::sleep(IDLE_CHECK_INTERVAL * 3 / 2).await;
    send.write_all(&length[2..]).await.unwrap();
    send.write_all(&[MSG_FRAME_PLAINTEXT]).await.unwrap();
    send.write_all(&ping).await.unwrap();

    let reply_length =
        tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_u32()).await;
    assert!(reply_length.expect("the ping is answered").is_ok());
}

/// A frame longer than any message drops the peer at once.
#[tokio::test]
async fn test_an_oversized_message_drops_the_peer() {
    let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
    let (ctx, mut send, _recv, _endpoints) = node_reading_a_peer(peer).await;
    send.write_all(&(MAX_MESSAGE_SIZE as u32 + 1).to_be_bytes())
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while ctx.peers.read().await.contains(&peer) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the peer is dropped");
}

/// An empty frame and a frame of an unknown kind each count as a malformed message,
/// so a peer that keeps sending them is dropped, as one whose bytes do not decode is.
#[tokio::test]
async fn test_empty_and_unknown_frames_drop_the_peer() {
    for frame in [vec![], vec![0x7f, 0]] {
        let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        let (ctx, mut send, _recv, _endpoints) = node_reading_a_peer(peer).await;
        for _ in 0..MAX_INVALID_MESSAGES {
            let mut bytes = (frame.len() as u32).to_be_bytes().to_vec();
            bytes.extend_from_slice(&frame);
            let _ = send.write_all(&bytes).await;
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while ctx.peers.read().await.contains(&peer) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the peer is dropped");
    }
}

/// One IPv4 address holds at most `MAX_CONNECTIONS_PER_IP` connections. A
/// connection to the same address and port replaces its own and is not counted;
/// loopback and IPv6 are not limited.
#[test]
fn test_connections_per_ip_are_limited() {
    let at = |ip: &str, port: u16| SocketAddr::new(ip.parse().unwrap(), port);
    let open: Vec<SocketAddr> = (0..MAX_CONNECTIONS_PER_IP as u16)
        .map(|i| at("198.51.100.9", 30_000 + i))
        .collect();
    assert!(ip_is_full(at("198.51.100.9", 40_000), open.clone()));
    assert!(!ip_is_full(at("198.51.100.9", 30_000), open.clone()));
    assert!(!ip_is_full(at("198.51.100.10", 40_000), open.clone()));
    assert!(!ip_is_full(
        at("198.51.100.9", 40_000),
        open[1..].iter().copied()
    ));

    let local: Vec<SocketAddr> = (0..10).map(|i| at("127.0.0.1", 30_000 + i)).collect();
    assert!(!ip_is_full(at("127.0.0.1", 40_000), local));
    let v6: Vec<SocketAddr> = (0..10).map(|i| at("2001:db8::1", 30_000 + i)).collect();
    assert!(!ip_is_full(at("2001:db8::1", 40_000), v6));
}

/// Every inbound slot can be used: a new connection is recorded before the slots are
/// counted, and must not count against itself. With one slot it did, so a node with
/// a small `--max-peers` took no inbound peer at all.
#[test]
fn test_the_last_inbound_slot_can_be_used() {
    let at = |n: u8| SocketAddr::from(([198, 51, 100, n], 30_480));
    for max_peers in [1, 3, 10, 50] {
        let slots = inbound_slots(max_peers);
        let mut connections = HashMap::from([(at(200), ConnectionType::Outbound)]);
        for n in 1..=slots as u8 {
            connections.insert(at(n), ConnectionType::Inbound);
            assert!(
                !inbound_is_full(at(n), &connections, slots),
                "peer {n} of {slots}"
            );
        }
        let local = SocketAddr::from(([127, 0, 0, 1], 30_480));
        for (addr, full) in [(at(100), true), (local, false)] {
            connections.insert(addr, ConnectionType::Inbound);
            assert_eq!(inbound_is_full(addr, &connections, slots), full);
            connections.remove(&addr);
        }
    }
}

/// A peer list is read only as the answer to this node's own `RequestPeers`, and
/// only once. One sent unasked used to be read in full: a peer could keep the
/// dial queue full of addresses that never answer.
#[tokio::test]
async fn test_a_peer_list_sent_unasked_is_ignored() {
    let (streams, peer, _accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let stream = streams.lock().await[&peer].clone();
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone();
    let list = |last: u8| NetworkMessage::Peers {
        addresses: vec![format!("8.8.8.{}:30481", last)],
    };
    let read = |message: NetworkMessage| {
        let (ctx, stream) = (ctx.clone(), stream.clone());
        async move {
            process_message_with_arc(
                message,
                &ctx.blockchain,
                &ctx.peers,
                &stream,
                peer,
                &ctx.orphan_pool,
                None,
                &ctx.gossip_streams,
                None,
                ctx.listen_addr,
                None,
                &ctx.tx_seen,
                &ctx.block_seen,
                &ctx.peer_scores,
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
            .unwrap();
        }
    };
    let stored = || async {
        ctx.peer_exchange_lists
            .read()
            .await
            .get(&peer)
            .map(|l| l.iter().copied().collect::<Vec<_>>())
    };
    let answer: SocketAddr = "8.8.8.2:30481".parse().unwrap();

    read(list(1)).await;
    assert_eq!(stored().await, None, "a list sent unasked is not read");

    ctx.peers_asked.write().await.insert(peer);
    read(list(2)).await;
    assert_eq!(stored().await, Some(vec![answer]));

    read(list(3)).await;
    assert_eq!(
        stored().await,
        Some(vec![answer]),
        "the answer used up the request"
    );
}

/// No more addresses are read from a peer list than a node sends in one. Two peers
/// with the same list keep their scores: either may have copied the other's.
#[tokio::test]
async fn test_a_long_or_copied_peer_list() {
    let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
    let (ctx, mut send, _recv, _endpoints) = node_reading_a_peer(peer).await;
    let addresses: Vec<String> = (0..200).map(|i| format!("8.8.{}.1:30481", i)).collect();
    let listed: HashSet<SocketAddr> = addresses[..MAX_PEERS_SHARED]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
    let honest: SocketAddr = "10.9.0.7:30481".parse().unwrap();
    for addr in [peer, honest] {
        let mut scores = ctx.peer_scores.write().await;
        scores.insert(addr, PeerScore::default());
    }
    ctx.peer_exchange_lists
        .write()
        .await
        .insert(honest, listed.clone());

    ctx.peers_asked.write().await.insert(peer);
    let list = timestamped(NetworkMessage::Peers { addresses });
    write_framed(&mut send, &bincode::serialize(&list).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !ctx.peer_exchange_lists.read().await.contains_key(&peer) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the list is read");
    assert_eq!(ctx.peer_exchange_lists.read().await[&peer], listed);
    for addr in [peer, honest] {
        assert_eq!(
            ctx.peer_scores
                .read()
                .await
                .get(&addr)
                .unwrap()
                .failure_count,
            0
        );
    }
}

/// Starting does not wait for saved peers to be dialled, and loads a bounded number.
/// Until its dial succeeds a saved peer is not a connected one: nothing is relayed
/// to it, and it takes no peer's place. It is still saved for the next start.
#[tokio::test]
async fn test_start_does_not_wait_for_saved_peers() {
    crate::quic_transport::init_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let chain = Arc::new(RwLock::new(Blockchain::with_storage(db).unwrap()));
    let id = crate::types::Hash([7; 32]);
    for port in 1..=MAX_SAVED_PEERS as u16 + 10 {
        persist_peer(&chain, &SocketAddr::from(([203, 0, 113, 9], port)), &id).await;
    }
    let mut network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
    // A dialler that never finishes its first dial.
    let (tx, _rx) = mpsc::channel(1);
    network.set_peer_connect_tx(tx);
    tokio::time::timeout(std::time::Duration::from_secs(10), network.start())
        .await
        .expect("start returns")
        .unwrap();
    assert!(network.get_peers().await.is_empty());
    assert!(network.select_peers_for_fanout(3).await.is_empty());
    assert_eq!(network.peers_to_save().await.len(), MAX_SAVED_PEERS);
    network.stop().await;
}

/// A banned address is not dialled, so peer exchange cannot bring it straight back.
#[tokio::test]
async fn test_a_banned_address_is_not_dialled() {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
    let addr: SocketAddr = "198.51.100.7:30481".parse().unwrap();
    network
        .peer_scores
        .write()
        .await
        .ban(&addr, "test".to_string(), Instant::now());
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        network.connect_peer(addr),
    )
    .await
    .expect("refused at once");
    let err = result.expect_err("a banned address is refused");
    assert!(err.to_string().contains("banned"), "{}", err);
}

/// A dialled peer whose gossip stream cannot be set up gives back everything
/// `try_connect_peer` recorded for it, and its connection is closed. When writing
/// the handshake failed, its outbound place stayed taken until a restart.
#[tokio::test]
async fn test_a_failed_dial_gives_back_its_outbound_place() {
    let (dialed, _accepted, _endpoints) = connected_pair().await;
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let network = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());
    let addr: SocketAddr = "198.51.100.8:30481".parse().unwrap();
    let subnet = subnet_prefix_16(&addr).expect("counted by subnet");
    // As `try_connect_peer` leaves them before it opens the gossip stream.
    network.peers.write().await.insert(addr);
    network.peer_count_atomic.store(1, Ordering::Relaxed);
    network
        .peer_scores
        .write()
        .await
        .insert(addr, PeerScore::default());
    network
        .peer_quic_connections
        .lock()
        .await
        .insert(addr, dialed.clone());
    network
        .connection_types
        .write()
        .await
        .insert(addr, ConnectionType::Outbound);
    network.subnet_peer_counts.write().await.insert(subnet, 1);
    persist_peer(&chain, &addr, &crate::types::Hash([7; 32])).await;

    network.undo_outbound_peer(addr, &dialed).await;

    assert!(network.peers.read().await.is_empty());
    assert_eq!(network.peer_count_atomic.load(Ordering::Relaxed), 0);
    assert!(network.peer_scores.read().await.get(&addr).is_none());
    assert!(network.peer_quic_connections.lock().await.is_empty());
    assert!(network.connection_types.read().await.is_empty());
    assert!(!network
        .subnet_peer_counts
        .read()
        .await
        .contains_key(&subnet));
    assert!(load_persisted_peers(&chain).await.is_empty());
    assert!(dialed.close_reason().is_some());
}

/// A peer whose connection closes before it opens a gossip stream leaves no peer
/// state behind. Its entries used to stay until a restart, each holding an inbound
/// place, so a handful of such connections kept every new peer out.
#[tokio::test]
async fn test_a_connection_closed_before_gossip_leaves_no_peer_state() {
    let (dialed, accepted, _endpoints) = connected_pair().await;
    let peer = accepted.remote_address();
    let ctx = node_with_peer(peer, &accepted).await;
    ctx.connection_types
        .write()
        .await
        .insert(peer, ConnectionType::Inbound);
    let handler = tokio::spawn(handle_connection_streams(accepted, peer, ctx.clone()));

    dialed.close(0u32.into(), b"bye");
    tokio::time::timeout(std::time::Duration::from_secs(5), handler)
        .await
        .expect("the handler ends with the connection")
        .unwrap();
    assert!(!ctx.peers.read().await.contains(&peer));
    assert_eq!(ctx.peer_count_atomic.load(Ordering::Relaxed), 0);
    assert!(!ctx.connection_types.read().await.contains_key(&peer));
    assert!(!ctx.quic_connections.lock().await.contains_key(&peer));
}

/// Peers that dialled this node are not saved for the next start, as the changelog
/// says; peers it dialled and saved peers not yet connected are.
#[tokio::test]
async fn test_inbound_peers_are_not_saved() {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
    let dialled: SocketAddr = "198.51.100.1:30481".parse().unwrap();
    let inbound: SocketAddr = "198.51.100.2:51234".parse().unwrap();
    let saved: SocketAddr = "198.51.100.3:30481".parse().unwrap();
    network.peers.write().await.extend([dialled, inbound]);
    network.saved_peers.write().await.insert(saved);
    let mut types = network.connection_types.write().await;
    types.insert(dialled, ConnectionType::Outbound);
    types.insert(inbound, ConnectionType::Inbound);
    drop(types);
    let mut kept = network.peers_to_save().await;
    kept.sort();
    assert_eq!(kept, vec![dialled, saved]);
}

/// A banned peer's sync request is refused and its connection closed.
#[tokio::test]
async fn test_a_banned_peer_cannot_sync() {
    let (dialed, accepted, _endpoints) = connected_pair().await;
    let peer = accepted.remote_address();
    let ctx = node_with_peer(peer, &accepted).await;
    ctx.peer_scores
        .write()
        .await
        .ban(&peer, "test".to_string(), Instant::now());
    tokio::spawn(handle_connection_streams(accepted, peer, ctx.clone()));

    let (mut send, _recv) = dialed.open_bi().await.unwrap();
    send.write_all(&[STREAM_TYPE_SYNC]).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), dialed.closed())
        .await
        .expect("the connection must be closed");
    assert!(!ctx.peers.read().await.contains(&peer));
}

/// A block request waits while the node's reply slots are all taken, and is answered
/// once one frees.
#[tokio::test]
async fn test_a_block_request_waits_for_a_free_reply_slot() {
    let (dialed, accepted, _endpoints) = connected_pair().await;
    let peer = accepted.remote_address();
    let ctx = node_with_peer(peer, &accepted).await;
    let held = ctx
        .sync_reply_slots
        .acquire_many(SYNC_REPLIES_TOTAL as u32)
        .await
        .unwrap();
    tokio::spawn(handle_connection_streams(accepted, peer, ctx.clone()));

    let (mut send, mut recv) = dialed.open_bi().await.unwrap();
    let mut request = vec![STREAM_TYPE_SYNC];
    request.extend_from_slice(sync::SYNC_MAGIC);
    request.push(sync::SYNC_VERSION);
    request.push(sync::SyncRequestType::GetBlocksAfter as u8);
    request.extend_from_slice(&sync::encode_blocks_after(&[Hash([0; 32])], 0, 10));
    send.write_all(&request).await.unwrap();

    let mut len = [0u8; 4];
    let early = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        recv.read_exact(&mut len),
    )
    .await;
    assert!(early.is_err(), "no reply while every slot is taken");
    drop(held);
    tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_exact(&mut len))
        .await
        .expect("a reply once a slot frees")
        .unwrap();
}

/// Both sync replies bring the same blocks, and the one with each key once is smaller.
/// Its pages stop at `MAX_SYNC_RESPONSE_SIZE`.
#[tokio::test]
async fn test_sync_with_each_key_once_brings_the_same_blocks() {
    use crate::pqc::{PqAccount, PqAccountType, PqSignature};
    use sync::{KeysOncePage, SyncTransportOps};

    let (dialed, accepted, _endpoints) = connected_pair().await;
    let peer = accepted.remote_address();
    let ctx = node_with_peer(peer, &accepted).await;
    // The first one mines too.
    let accounts = [PqAccount::new_ml_dsa_87(), PqAccount::new_ml_dsa_87()];
    let fee = 100_000 * crate::blockchain::MIN_BASE_FEE_PER_GAS;
    for account in &accounts {
        let mut chain = ctx.blockchain.write().await;
        chain.set_balance(account.address(), 100 * fee).unwrap();
    }
    let transfer = |account: &PqAccount, nonce| {
        let mut tx = Transaction::new(account.address(), [8; 20], 0, fee, nonce);
        tx.gas_limit = 100_000;
        tx.with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(account)
            .unwrap()
    };
    // The second and third blocks after genesis do not fit in one page.
    let signature_sizes = [64, 64, 3 * 1024 * 1024, 3 * 1024 * 1024, 64];
    let mut parent = None;
    for (number, size) in (0u64..).zip(signature_sizes) {
        let mut header = crate::blockchain::BlockHeader::new(
            parent.into_iter().collect(),
            number,
            crate::types::StreamType::StreamA,
            4,
            1_000_000_000,
        );
        header.cumulative_work = 4 * (u128::from(number) + 1);
        header.pq_signature = Some(PqSignature::new(
            PqAccountType::MlDsa87,
            vec![1; size],
            accounts[0].public_key().to_vec(),
        ));
        let transactions = vec![
            transfer(&accounts[0], number),
            transfer(&accounts[1], 2 * number),
            transfer(&accounts[1], 2 * number + 1),
        ];
        let block = Block::new(header, transactions);
        parent = Some(block.hash);
        let mut chain = ctx.blockchain.write().await;
        chain.add_block_unchecked(block).await.unwrap();
    }
    let chain = ctx.blockchain.clone();
    let genesis = chain.read().await.get_block_by_number(0).unwrap().hash;
    tokio::spawn(handle_connection_streams(accepted, peer, ctx));

    let bytes = |blocks: &Vec<Block>| bincode::serialize(blocks).unwrap();
    let full = sync::QuicTransport::new(&dialed, false);
    let keys_once = sync::QuicTransport::new(&dialed, true);
    let want = full.download_blocks_after(&[genesis], 0, 2).await.unwrap();
    assert_eq!(want.len(), 2);
    let got = keys_once
        .download_blocks_after(&[genesis], 0, 2)
        .await
        .unwrap();
    assert!(bytes(&got) == bytes(&want));

    let chain = chain.read().await;
    let page = KeysOncePage::build(&chain, &[genesis], 0, 1);
    let one = chain.blocks_after(&[genesis], 0, 1, usize::MAX);
    // Four keys in the full form, two in the page, each index 4 bytes.
    assert_eq!(
        bytes(&one).len() - bincode::serialized_size(&page).unwrap() as usize,
        2 * 2592 - 4 * 4 - 3 * 8
    );
    for (offset, blocks) in [(0, 2), (2, 2), (3, 1)] {
        let page = KeysOncePage::build(&chain, &[genesis], offset, 100);
        assert_eq!(page.len(), blocks, "from {offset}");
        let got = KeysOncePage::decode(&bincode::serialize(&page).unwrap()).unwrap();
        let want = chain.blocks_after(&[genesis], offset, blocks, usize::MAX);
        assert!(bytes(&got) == bytes(&want), "from {offset}");
    }
}

/// A connection gets `SYNC_REPLIES_PER_PEER` block replies at once. The next is refused
/// without taking one of the node's slots.
#[tokio::test]
async fn test_a_connection_cannot_take_more_reply_slots() {
    let connection = tokio::sync::Semaphore::new(SYNC_REPLIES_PER_PEER);
    let node = tokio::sync::Semaphore::new(SYNC_REPLIES_TOTAL);
    let mut held = Vec::new();
    for _ in 0..SYNC_REPLIES_PER_PEER {
        held.push(sync_reply_slot(&connection, &node).await.expect("a slot"));
    }
    assert!(sync_reply_slot(&connection, &node).await.is_none());
    assert_eq!(
        node.available_permits(),
        SYNC_REPLIES_TOTAL - SYNC_REPLIES_PER_PEER
    );
    held.pop();
    assert!(sync_reply_slot(&connection, &node).await.is_some());
}

/// The network state of a node with an empty chain.
fn test_context() -> Arc<NetworkContext> {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone()
}

/// A peer without the Fork 5 bit is welcome until this node's chain reaches the
/// fork, then refused. Only a node with a height for the fork sends the bit.
#[tokio::test]
async fn test_peers_need_the_fork_bit_once_the_chain_reaches_it() {
    assert_eq!(
        local_capabilities(&ForkSchedule::default()),
        LOCAL_CAPABILITIES
    );
    assert_eq!(LOCAL_CAPABILITIES & CAP_FORK5, 0);
    let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
    assert_eq!(local_capabilities(&forks), LOCAL_CAPABILITIES | CAP_FORK5);

    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let mut node = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());
    node.set_forks(forks);
    let peer = |n| SocketAddr::from(([10, 0, 0, n], 9000));
    let newer = LOCAL_CAPABILITIES | CAP_FORK5 | 1 << 20;
    for (n, caps) in [
        (1, LOCAL_CAPABILITIES),
        (2, local_capabilities(&forks)),
        (3, newer),
    ] {
        admit_handshake(&node.ctx, peer(n), caps).await.unwrap();
    }
    // Peer 1 does not know the fork, peer 3 runs rules this node doesn't know.
    assert_eq!(node.peer_readiness().await, (1, 1));
    // Without a height for Fork 5, peer 2 runs newer rules as well, though this
    // node has the code for them.
    node.set_forks(ForkSchedule::default());
    assert_eq!(node.peer_readiness().await, (0, 2));
    node.set_forks(forks);

    let header = crate::blockchain::BlockHeader::new(
        vec![],
        0,
        crate::types::StreamType::StreamA,
        4,
        1_000_000_000,
    );
    let genesis = Block::new(header.clone(), vec![]);
    let mut first = header;
    first.parent_hashes = vec![genesis.hash];
    first.block_number = 1;
    // Each block counts its own difficulty and its parent's.
    first.cumulative_work = 8;
    for block in [genesis, Block::new(first, vec![])] {
        chain
            .write()
            .await
            .add_block_unchecked(block)
            .await
            .unwrap();
    }
    assert!(admit_handshake(&node.ctx, peer(1), LOCAL_CAPABILITIES)
        .await
        .is_err());
    assert!(
        admit_handshake(&node.ctx, peer(2), local_capabilities(&forks))
            .await
            .is_ok()
    );

    // With Fork 6 too: the chain's tip is block 1. A peer that knows only Fork 5 is
    // welcome while Fork 6 is ahead, counted as not ready, and refused once the
    // chain has reached Fork 6.
    let fork5_only = LOCAL_CAPABILITIES | CAP_FORK5;
    let ahead = ForkSchedule::for_chain(1, Some(1), Some(2), None).unwrap();
    assert_eq!(
        local_capabilities(&ahead),
        LOCAL_CAPABILITIES | CAP_FORK5 | CAP_FORK6
    );
    node.set_forks(ahead);
    admit_handshake(&node.ctx, peer(4), fork5_only)
        .await
        .unwrap();
    assert!(node.peer_readiness().await.0 >= 1);
    node.set_forks(ForkSchedule::for_chain(1, Some(1), Some(1), None).unwrap());
    assert!(admit_handshake(&node.ctx, peer(5), fork5_only)
        .await
        .is_err());
    assert!(admit_handshake(
        &node.ctx,
        peer(6),
        LOCAL_CAPABILITIES | CAP_FORK5 | CAP_FORK6
    )
    .await
    .is_ok());

    // The same for Fork 7, one fork later.
    let through_fork6 = LOCAL_CAPABILITIES | CAP_FORK5 | CAP_FORK6;
    node.set_forks(ForkSchedule::for_chain(1, Some(1), Some(1), Some(2)).unwrap());
    assert_eq!(local_capabilities(&node.forks()), through_fork6 | CAP_FORK7);
    admit_handshake(&node.ctx, peer(7), through_fork6)
        .await
        .unwrap();
    node.set_forks(ForkSchedule::for_chain(1, Some(1), Some(1), Some(1)).unwrap());
    assert!(admit_handshake(&node.ctx, peer(8), through_fork6)
        .await
        .is_err());
    admit_handshake(&node.ctx, peer(8), through_fork6 | CAP_FORK7)
        .await
        .unwrap();
}

/// The first message must be a handshake: after any other, the check that the peer
/// is of this era never ran.
#[tokio::test]
async fn test_a_peer_that_skips_the_handshake_is_refused() {
    let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let gossip = streams.lock().await[&peer].clone();
    let ping = bincode::serialize(&timestamped(NetworkMessage::Ping { nonce: 1 })).unwrap();
    write_framed(&mut *gossip.lock().await, &ping)
        .await
        .unwrap();
    let (send, recv) = accepted.accept_bi().await.unwrap();

    let refused = process_gossip_handshake(send, recv, accepted.remote_address(), &test_context())
        .await
        .err();
    assert_eq!(refused.unwrap(), "the first message is not a handshake");
}

/// A handshake that claims to be longer than any real one is refused on its
/// length, before memory is set aside for it or the read waits for the rest.
#[tokio::test]
async fn test_an_oversized_gossip_handshake_is_refused() {
    let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let gossip = streams.lock().await[&peer].clone();
    let mut frame = (MAX_HANDSHAKE_SIZE as u32 + 1).to_be_bytes().to_vec();
    frame.push(MSG_FRAME_PLAINTEXT);
    gossip.lock().await.write_all(&frame).await.unwrap();
    let (send, recv) = accepted.accept_bi().await.unwrap();

    let refused = process_gossip_handshake(send, recv, accepted.remote_address(), &test_context())
        .await
        .err();
    assert_eq!(refused.unwrap(), "handshake of 4097 bytes is too large");
}

/// A reply to a request for blocks holds only the blocks that fit, however often
/// one is asked for.
#[tokio::test]
async fn test_a_reply_with_blocks_stops_at_its_size_limit() {
    use crate::blockchain::BlockHeader;
    use crate::types::StreamType;
    let mut chain = Blockchain::new();
    let header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
    let block = Block::new(header, vec![]);
    let (hash, size) = (block.hash, block.encoded_size());
    chain.add_block_unchecked(block).await.unwrap();

    let unknown = Hash([9; 32]);
    assert_eq!(blocks_for_reply(&chain, &[unknown, hash], size).len(), 1);
    assert_eq!(blocks_for_reply(&chain, &[hash; 10], 4 * size - 1).len(), 3);
}

/// Handle one message from `peer` as the receive loop would, on a node with no
/// mining manager.
async fn handle_from(
    ctx: &NetworkContext,
    stream: &Arc<Mutex<quinn::SendStream>>,
    peer: SocketAddr,
    message: NetworkMessage,
) {
    process_message_with_arc(
        message,
        &ctx.blockchain,
        &ctx.peers,
        stream,
        peer,
        &ctx.orphan_pool,
        None,
        &ctx.gossip_streams,
        None,
        ctx.listen_addr,
        None,
        &ctx.tx_seen,
        &ctx.block_seen,
        &ctx.peer_scores,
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
    .unwrap();
}

/// A compact block whose header fails the checks that need only the header is
/// refused before its transactions are looked up, and its sender is penalized.
/// It used to be passed on to a full-block request with no penalty.
#[tokio::test]
async fn test_a_compact_block_with_a_bad_header_is_penalized() {
    use crate::blockchain::BlockHeader;
    use crate::types::StreamType;
    let (streams, peer, _accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let stream = streams.lock().await[&peer].clone();
    let ctx = NetworkManager::new(
        Arc::new(RwLock::new(Blockchain::new())),
        "127.0.0.1:0".parse().unwrap(),
    )
    .ctx
    .clone();

    // Declared far above the floor and not mined, so its hash cannot meet it.
    let header = BlockHeader::new(vec![Hash([7; 32])], 5, StreamType::StreamA, 1 << 40, 1);
    let block = Block::new(header, vec![]);
    let compact_block = sync::CompactBlock::from_block(&block, &HashSet::new());
    handle_from(
        &ctx,
        &stream,
        peer,
        NetworkMessage::NewCompactBlock { compact_block },
    )
    .await;

    let scores = ctx.peer_scores.read().await;
    assert!(scores.get(&peer).is_some_and(|s| s.invalid_blocks > 0));
    assert!(!ctx.block_seen.read().await.contains_key(&block.hash));
}

/// A block in a sync reply that passes the checks without parents but is refused
/// when added (here, a wrong number) penalizes its sender, as a gossiped one does.
#[tokio::test]
async fn test_a_synced_block_refused_when_added_is_penalized() {
    use crate::blockchain::BlockHeader;
    use crate::types::StreamType;
    let (streams, peer, _accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let stream = streams.lock().await[&peer].clone();
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let floor = crate::pow::initial_difficulty(StreamType::StreamA);
    let genesis = Block::new(
        BlockHeader::new(vec![], 0, StreamType::StreamA, floor, 1_000_000_000),
        vec![],
    );
    let genesis_hash = genesis.hash;
    chain
        .write()
        .await
        .add_block_unchecked(genesis)
        .await
        .unwrap();
    let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone();

    // A child of genesis claiming number 5: mined and signed, so it passes
    // `precheck_block`, but its number does not follow from its parent.
    let mut header = BlockHeader::new(
        vec![genesis_hash],
        5,
        StreamType::StreamA,
        floor,
        1_000_000_000,
    );
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
    let mut block = Block::new(header, vec![]);
    while !crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
        block.header.nonce += 1;
        block.hash = block.calculate_hash();
    }
    let signature = miner
        .sign(
            crate::pqc::SignaturePurpose::BlockHeader,
            &block.header.calculate_signing_hash(),
        )
        .unwrap();
    block.header.pq_signature = Some(signature);
    assert_eq!(Blockchain::precheck_block(&block, &ctx.forks), Ok(()));

    handle_from(
        &ctx,
        &stream,
        peer,
        NetworkMessage::Blocks {
            blocks: vec![block.clone()],
        },
    )
    .await;

    assert!(ctx
        .blockchain
        .read()
        .await
        .get_block_by_hash(&block.hash)
        .is_none());
    let scores = ctx.peer_scores.read().await;
    assert!(scores.get(&peer).is_some_and(|s| s.invalid_blocks > 0));
}

/// The far end of a gossip stream, which reads what is written to it and never answers.
struct SilentPeer {
    connection: quinn::Connection,
    recv: Option<quinn::RecvStream>,
}

impl SilentPeer {
    fn new(connection: quinn::Connection) -> Self {
        Self {
            connection,
            recv: None,
        }
    }

    /// Whether the start of a message arrives within `ms`.
    async fn is_asked(&mut self, ms: u64) -> bool {
        let read = async {
            if self.recv.is_none() {
                self.recv = Some(self.connection.accept_bi().await.unwrap().1);
            }
            let recv = self.recv.as_mut().unwrap();
            recv.read_exact(&mut [0u8; 1]).await.is_ok()
        };
        let wait = std::time::Duration::from_millis(ms);
        tokio::time::timeout(wait, read).await.unwrap_or(false)
    }
}

/// Several peers announce a block this node can't rebuild. The first is asked for it
/// in full, and the others only when it does not answer: anyone can send a compact
/// block with a real block's header and made-up short IDs, and then keep quiet.
#[tokio::test]
async fn test_a_block_is_asked_from_the_other_peers_when_the_first_is_silent() {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone();
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let stream_type = crate::types::StreamType::StreamA;
    let block = peer_block_check_tests::mined_block(&miner, stream_type, 0);
    let mut compact_block = sync::CompactBlock::from_block(&block, &HashSet::new());
    compact_block.short_ids = vec![[7; 6]];

    let mut open = Vec::new();
    for _ in 0..3 {
        let (streams, peer, accepted, endpoints) = gossip_stream_to_a_silent_peer().await;
        let stream = streams.lock().await[&peer].clone();
        ctx.gossip_streams.lock().await.insert(peer, stream.clone());
        let message = NetworkMessage::NewCompactBlock {
            compact_block: compact_block.clone(),
        };
        handle_from(&ctx, &stream, peer, message).await;
        open.push((SilentPeer::new(accepted), endpoints));
        assert!(!ctx.block_seen.read().await.contains_key(&block.hash));
    }

    let [(first, _open1), (second, _open2), (third, _open3)] = &mut open[..] else {
        unreachable!("three peers");
    };
    assert!(first.is_asked(1_000).await, "the first peer must be asked");
    let asked = tokio::join!(second.is_asked(300), third.is_asked(300));
    assert_eq!(asked, (false, false), "one copy of the block is enough");
    let asked = tokio::join!(second.is_asked(5_000), third.is_asked(5_000));
    assert_eq!(asked, (true, true), "the block must not depend on one peer");
}

/// A block that came whole, after this node asked for it, goes on to the other peers
/// like one that was announced, and so does an orphan that was waiting for it. A peer
/// connected only through this node has no other way to get them soon.
#[tokio::test]
async fn test_blocks_asked_for_and_their_orphans_are_relayed() {
    let (chain, blocks) = peer_block_check_tests::chain_and_next_blocks(2).await;
    let [parent, orphan] = <[Block; 2]>::try_from(blocks).unwrap();
    let chain = Arc::new(RwLock::new(chain));
    let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone();
    let (sender_streams, sender, _sender_side, _open) = gossip_stream_to_a_silent_peer().await;
    let (other_streams, other, other_side, _open2) = gossip_stream_to_a_silent_peer().await;
    let sender_stream = sender_streams.lock().await[&sender].clone();
    for (peer, stream) in [
        (sender, sender_stream.clone()),
        (other, other_streams.lock().await[&other].clone()),
    ] {
        ctx.peers.write().await.insert(peer);
        ctx.gossip_streams.lock().await.insert(peer, stream);
    }

    let message = NetworkMessage::NewBlock {
        block: orphan.clone(),
    };
    handle_from(&ctx, &sender_stream, sender, message).await;
    assert!(ctx.orphan_pool.is_orphan(&orphan.hash).await);
    let message = NetworkMessage::Blocks {
        blocks: vec![parent.clone()],
    };
    handle_from(&ctx, &sender_stream, sender, message).await;

    let relayed = async {
        let (_send, mut recv) = other_side.accept_bi().await.unwrap();
        let mut hashes = Vec::new();
        while hashes.len() < 2 {
            let mut length = [0u8; 4];
            recv.read_exact(&mut length).await.unwrap();
            // The frame byte, then the message.
            let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
            recv.read_exact(&mut frame).await.unwrap();
            let sent: TimestampedMessage = bincode::deserialize(&frame[1..]).unwrap();
            let NetworkMessage::NewBlock { block } = sent.message else {
                panic!("not a block: {:?}", sent.message);
            };
            hashes.push(block.hash);
        }
        hashes
    };
    let relayed = tokio::time::timeout(std::time::Duration::from_secs(10), relayed)
        .await
        .expect("the blocks must go on to the other peer");
    assert_eq!(relayed, [parent.hash, orphan.hash]);
    assert_eq!(ctx.local_tip_height.load(Ordering::Relaxed), 2);
}

/// Valid blocks stamped past this node's clock are refused for now, not held against
/// the peer that passes them on: the slow clock may be this node's. They are
/// forgotten as seen, so they are taken when they come again.
#[tokio::test]
async fn test_blocks_ahead_of_the_clock_do_not_ban_the_sender() {
    let (chain, next) = peer_block_check_tests::chain_and_next_blocks(1).await;
    let genesis = next[0].header.parent_hashes[0];
    let ahead = unix_now_secs() + 120;
    let blocks: Vec<Block> = (0..2 * MAX_INVALID_BLOCKS)
        .map(|n| peer_block_check_tests::sealed_child(&chain, genesis, 1, ahead + n, 0))
        .collect();
    let chain = Arc::new(RwLock::new(chain));
    let ctx = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap())
        .ctx
        .clone();
    let (streams, peer, _accepted, _open) = gossip_stream_to_a_silent_peer().await;
    let stream = streams.lock().await[&peer].clone();

    let (announced, asked_for) = blocks.split_at(MAX_INVALID_BLOCKS as usize);
    for block in announced {
        let block = block.clone();
        handle_from(&ctx, &stream, peer, NetworkMessage::NewBlock { block }).await;
    }
    let message = NetworkMessage::Blocks {
        blocks: asked_for.to_vec(),
    };
    handle_from(&ctx, &stream, peer, message).await;

    for block in &blocks {
        assert!(!chain.read().await.has_block_hash(&block.hash));
        assert!(!ctx.block_seen.read().await.contains_key(&block.hash));
    }
    let scores = ctx.peer_scores.read().await;
    assert!(!scores.is_banned(&peer));
    assert_eq!(scores.get(&peer).map_or(0, |s| s.invalid_blocks), 0);

    // A block that is wrong whatever the time still counts.
    drop(scores);
    let chain_now = chain.read().await;
    let wrong_work =
        peer_block_check_tests::sealed_child(&chain_now, genesis, 1, unix_now_secs(), 1);
    drop(chain_now);
    let message = NetworkMessage::NewBlock { block: wrong_work };
    handle_from(&ctx, &stream, peer, message).await;
    assert_eq!(ctx.peer_scores.read().await[&peer].invalid_blocks, 1);
}

/// Once the block is here, nobody else is asked for it, and it is no longer tracked.
#[tokio::test]
async fn test_a_block_that_arrived_is_not_asked_for_again() {
    let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let block = Block::new(
        crate::blockchain::BlockHeader::new(vec![], 0, crate::types::StreamType::StreamA, 4, 1),
        vec![],
    );
    let mut chain = Blockchain::new();
    chain.add_genesis(block.clone(), &[]).await.unwrap();
    let chain = Arc::new(RwLock::new(chain));
    let pool = Arc::new(sync::OrphanPool::new(10));
    let requests = Arc::new(block_requests::BlockRequests::new(streams));
    let first: SocketAddr = "127.0.0.1:9".parse().unwrap();

    assert!(requests.ask_now(block.hash, first, &chain, &pool).await);
    assert!(!requests.ask_now(block.hash, peer, &chain, &pool).await);
    let wait = block_requests::BLOCK_REQUEST_WAIT.as_millis() as u64 + 1_000;
    let asked = SilentPeer::new(accepted).is_asked(wait).await;
    assert!(!asked, "asked for a block it holds");
    // The tracker's own task ends the wait, so give it time on a busy machine.
    let free = async {
        while !requests.ask_now(block.hash, peer, &chain, &pool).await {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let limit = std::time::Duration::from_secs(10);
    let freed = tokio::time::timeout(limit, free).await;
    assert!(freed.is_ok(), "the block is still tracked");
}

/// A write that waits too long for its turn on a busy stream is given up on, but
/// the stream is kept: in load test 6 (2026-12-14) the queue on a slow but
/// working stream passed the timeout, and each write that did dropped the stream.
#[tokio::test]
async fn test_waiting_for_a_busy_gossip_stream_does_not_drop_it() {
    let (streams, peer, _accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let stream = streams.lock().await.get(&peer).unwrap().clone();
    let timeout = std::time::Duration::from_millis(200);
    let write = || write_gossip_within(&streams, peer, MSG_FRAME_PLAINTEXT, b"x", timeout);

    let busy = stream.lock().await;
    assert!(write().await.unwrap_err().contains("busy"));
    drop(busy);

    assert_eq!(write().await, Ok(true), "the stream must still be there");
}

/// Nothing is written after a frame that was cut off part way: a write already
/// waiting for the stream fails, and the peer sees the stream reset. Written
/// after it, the peer would read the next frame from the middle of the cut one.
#[tokio::test]
async fn test_nothing_follows_a_gossip_frame_that_timed_out() {
    let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    // Keeps the connection open, as the node does. Closed along with its last stream,
    // it could reach the peer before the reset.
    let _open = streams.lock().await[&peer].clone();
    let write = |data: Vec<u8>, timeout_ms: u64| {
        let streams = streams.clone();
        tokio::spawn(async move {
            let timeout = std::time::Duration::from_millis(timeout_ms);
            write_gossip_within(&streams, peer, MSG_FRAME_PLAINTEXT, &data, timeout).await
        })
    };
    // More than the peer's window, so it stalls part way.
    let cut = write(vec![0u8; 16 * 1024 * 1024], 500);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let waiting = write(vec![1u8; 100], 5_000);

    assert!(cut.await.unwrap().unwrap_err().contains("timed out"));
    // The peer reads again, so a write after the cut frame would go through.
    let (_send, mut recv) = accepted.accept_bi().await.unwrap();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        recv.read_to_end(32 * 1024 * 1024),
    );
    let (read, waiting) = tokio::join!(read, waiting);
    assert!(waiting.unwrap().is_err(), "wrote after a cut frame");
    let read = read.expect("the peer must see the stream end");
    assert!(
        matches!(
            read,
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))
        ),
        "the peer must see a reset, not a frame"
    );
}

/// The same when the caller goes away in the middle of a write, as an RPC
/// request does when its client disconnects. The next write finds the stream
/// unusable and drops it, so the connection is set up again.
#[tokio::test]
async fn test_nothing_follows_a_gossip_frame_whose_writer_went_away() {
    let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
    let write = tokio::spawn({
        let streams = streams.clone();
        async move {
            let big = vec![0u8; 16 * 1024 * 1024];
            write_gossip(&streams, peer, MSG_FRAME_PLAINTEXT, &big).await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    write.abort();
    let _ = write.await;

    let (_send, mut recv) = accepted.accept_bi().await.unwrap();
    tokio::spawn(async move { recv.read_to_end(32 * 1024 * 1024).await });
    assert!(
        write_gossip(&streams, peer, MSG_FRAME_PLAINTEXT, b"x")
            .await
            .is_err(),
        "wrote after a cut frame"
    );
    assert!(!streams.lock().await.contains_key(&peer));
}

/// A connected peer whose gossip stream is gone has its connection closed on the
/// second check in a row, so it can be dialled again; a peer with a stream, or
/// one missing it on a single check, keeps its connection. On the testnet
/// (2026-12-13) node A dropped its stream to node B after a slow write and sent
/// it no blocks for almost six hours.
#[tokio::test]
async fn test_a_connection_that_lost_its_gossip_stream_is_closed() {
    crate::quic_transport::init_crypto_provider();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let mut dialed = Vec::new();
    let mut accepted = Vec::new();
    for _ in 0..2 {
        let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let peer = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                peer,
                "irondag",
            )
            .unwrap();
        let accepting = async { listener.accept().await.unwrap().await.unwrap() };
        let (connection, theirs) = tokio::join!(connecting, accepting);
        dialed.push((peer, connection.unwrap()));
        accepted.push((listener, theirs));
    }
    let (lost, lost_conn) = dialed[0].clone();
    let (healthy, healthy_conn) = dialed[1].clone();
    let connections = Mutex::new(HashMap::from([
        (lost, lost_conn.clone()),
        (healthy, healthy_conn.clone()),
    ]));
    let streams: Mutex<HashMap<SocketAddr, GossipStream>> = Mutex::new(HashMap::from([(
        healthy,
        Arc::new(Mutex::new(healthy_conn.open_bi().await.unwrap().0)),
    )]));
    let connected = [lost, healthy];
    let mut missing = HashSet::new();

    // The first check only notes the peer without a stream.
    let closed =
        close_gossipless_connections(&connections, &streams, &connected, &mut missing).await;
    assert!(closed.is_empty());
    assert!(lost_conn.close_reason().is_none());

    // The second in a row closes its connection, and only its.
    let closed =
        close_gossipless_connections(&connections, &streams, &connected, &mut missing).await;
    assert_eq!(closed, vec![lost]);
    assert!(healthy_conn.close_reason().is_none());
    let reason = tokio::time::timeout(std::time::Duration::from_secs(5), accepted[0].1.closed())
        .await
        .expect("the peer must see the connection close");
    assert!(
        matches!(reason, quinn::ConnectionError::ApplicationClosed(ref c)
            if c.error_code == quinn::VarInt::from_u32(GOSSIP_LOST_CLOSE)),
        "{reason:?}"
    );

    // A closed connection is not closed again.
    let closed =
        close_gossipless_connections(&connections, &streams, &connected, &mut missing).await;
    assert!(closed.is_empty());

    // Only a live connection without a stream is worth a warning on a block send.
    assert!(is_live(Some(&healthy_conn)));
    assert!(!is_live(Some(&lost_conn)));
    assert!(!is_live(None));
}

/// A saved peer that cannot be dialled leaves storage, so it is not tried at every
/// start. A peer with a connection, even a closed one, is left to that connection's
/// cleanup.
#[tokio::test]
async fn test_a_saved_peer_that_cannot_be_dialled_is_forgotten() {
    crate::quic_transport::init_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
    let chain = Arc::new(RwLock::new(Blockchain::with_storage(db).unwrap()));
    // No endpoint is started, so every dial fails at once.
    let network = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());

    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let connected = listener.local_addr().unwrap();
    let connecting = dialer
        .connect_with(
            crate::quic_transport::get_or_init_client_config(),
            connected,
            "irondag",
        )
        .unwrap();
    let accepting = async { listener.accept().await.unwrap().await.unwrap() };
    let (connection, _theirs) = tokio::join!(connecting, accepting);
    let connection = connection.unwrap();
    connection.close(0u32.into(), b"test");

    // A saved peer with no connection, as startup leaves it, and a counted peer whose
    // closed connection is not cleaned up yet.
    let stale: SocketAddr = "203.0.113.9:52114".parse().unwrap();
    let id = crate::types::Hash([7; 32]);
    for addr in [stale, connected] {
        persist_peer(&chain, &addr, &id).await;
        network.saved_peers.write().await.insert(addr);
    }
    network.peers.write().await.insert(connected);
    network
        .peer_scores
        .write()
        .await
        .insert(connected, PeerScore::default());
    network
        .peer_quic_connections
        .lock()
        .await
        .insert(connected, connection);
    network.peer_count_atomic.store(1, Ordering::Relaxed);

    for addr in [stale, connected] {
        assert!(network.connect_peer(addr).await.is_err());
    }

    assert_eq!(network.get_peers().await, vec![connected]);
    assert_eq!(network.peers_to_save().await, vec![connected]);
    assert!(network.peer_scores.read().await.contains_key(&connected));
    let saved: Vec<SocketAddr> = load_persisted_peers(&chain)
        .await
        .into_iter()
        .map(|(addr, _)| addr)
        .collect();
    assert_eq!(saved, vec![connected]);
    assert_eq!(network.peer_count_atomic.load(Ordering::Relaxed), 1);
}

/// A peer that stops reading must not hold up gossip to the others: the healthy
/// peer after it in the list gets the whole frame while the stalled write is still
/// waiting. Written one peer after another, it would wait for that write to give up.
#[tokio::test]
async fn test_gossip_to_all_does_not_wait_for_a_stalled_peer() {
    crate::quic_transport::init_crypto_provider();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let connect = |listener: &quinn::Endpoint| {
        let peer = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                peer,
                "irondag",
            )
            .unwrap();
        let listener = listener.clone();
        async move {
            let accepting = async { listener.accept().await.unwrap().await.unwrap() };
            let (dialed, accepted) = tokio::join!(connecting, accepting);
            (peer, dialed.unwrap(), accepted)
        }
    };

    // Stalled: never accepts the stream, so its receive window fills.
    let stalled_listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let (stalled, stalled_conn, _stalled_accepted) = connect(&stalled_listener).await;
    // Healthy: reads the whole frame.
    let healthy_listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let (healthy, healthy_conn, healthy_accepted) = connect(&healthy_listener).await;

    let payload = vec![7u8; 4 * 1024 * 1024];
    let streams: Mutex<HashMap<SocketAddr, GossipStream>> = Mutex::new(HashMap::from([
        (
            stalled,
            Arc::new(Mutex::new(stalled_conn.open_bi().await.unwrap().0)),
        ),
        (
            healthy,
            Arc::new(Mutex::new(healthy_conn.open_bi().await.unwrap().0)),
        ),
    ]));

    // Both limits are far above what the transfer takes, also on a busy machine: a
    // passing test waits for neither.
    let peers = [stalled, healthy];
    let write = write_gossip_to_all_within(
        &streams,
        &peers,
        MSG_FRAME_PLAINTEXT,
        &payload,
        std::time::Duration::from_secs(60),
    );
    tokio::pin!(write);
    let read = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let (_send, mut recv) = healthy_accepted.accept_bi().await.unwrap();
        let mut frame = vec![0u8; 4 + 1 + 4 * 1024 * 1024];
        recv.read_exact(&mut frame).await.unwrap();
    });
    tokio::select! {
        results = &mut write => panic!("the stalled write ended first: {results:?}"),
        read = read => read.expect("the healthy peer waited for the stalled one"),
    }

    // The stalled write ends with its connection.
    stalled_conn.close(0u32.into(), b"");
    let results = write.await;
    assert_eq!(results[0].0, stalled);
    assert!(results[0].1.is_err(), "{results:?}");
    assert_eq!(results[1], (healthy, Ok(true)));
}

/// The node keeps its ML-DSA identity across restarts, and a damaged key file
/// stops it instead of silently giving it a new identity (D5-1).
#[test]
fn test_node_identity_persists_and_bad_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_str().unwrap();

    let first = load_or_generate_node_identity(data_dir).unwrap();
    let again = load_or_generate_node_identity(data_dir).unwrap();
    assert_eq!(first.public_key(), again.public_key());
    assert_eq!(
        std::fs::read(dir.path().join("node_pq_key")).unwrap().len(),
        32
    );

    assert!(!dir.path().join("node_pq_key.tmp").exists());

    std::fs::write(dir.path().join("node_pq_key"), [1u8; 31]).unwrap();
    let err = load_or_generate_node_identity(data_dir).err().unwrap();
    assert!(err.contains("expected a 32-byte ML-DSA-87 seed"), "{}", err);
}

/// A temporary key file a crash left before its rename is replaced, and the key
/// that is saved is the one the node uses.
#[test]
fn test_a_leftover_temporary_key_file_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_str().unwrap();
    std::fs::write(dir.path().join("node_pq_key.tmp"), [9u8; 5]).unwrap();

    let identity = load_or_generate_node_identity(data_dir).unwrap();
    assert!(!dir.path().join("node_pq_key.tmp").exists());
    let reloaded = load_or_generate_node_identity(data_dir).unwrap();
    assert_eq!(identity.public_key(), reloaded.public_key());
}

// Tests for ban_duration_for_offense
#[test]
fn test_ban_duration_first_offense() {
    let d = ban_duration_for_offense(0);
    assert_eq!(d, std::time::Duration::from_secs(600)); // 10 minutes

    let d = ban_duration_for_offense(1);
    assert_eq!(d, std::time::Duration::from_secs(600)); // 10 minutes
}

#[test]
fn test_ban_duration_second_offense() {
    let d = ban_duration_for_offense(2);
    assert_eq!(d, std::time::Duration::from_secs(3600)); // 1 hour
}

#[test]
fn test_ban_duration_third_offense() {
    let d = ban_duration_for_offense(3);
    assert_eq!(d, std::time::Duration::from_secs(21600)); // 6 hours
}

#[test]
fn test_ban_duration_escalation_cap() {
    // Fourth offense and beyond should be capped at 24 hours
    assert_eq!(
        ban_duration_for_offense(4),
        std::time::Duration::from_secs(86400)
    );
    assert_eq!(
        ban_duration_for_offense(10),
        std::time::Duration::from_secs(86400)
    );
    assert_eq!(
        ban_duration_for_offense(100),
        std::time::Duration::from_secs(86400)
    );
    assert_eq!(
        ban_duration_for_offense(u32::MAX),
        std::time::Duration::from_secs(86400)
    );
}

// Tests for format_duration
#[test]
fn test_format_duration_seconds() {
    assert_eq!(format_duration(std::time::Duration::from_secs(0)), "0s");
    assert_eq!(format_duration(std::time::Duration::from_secs(30)), "30s");
    assert_eq!(format_duration(std::time::Duration::from_secs(59)), "59s");
}

#[test]
fn test_format_duration_minutes() {
    assert_eq!(format_duration(std::time::Duration::from_secs(60)), "1m");
    assert_eq!(format_duration(std::time::Duration::from_secs(600)), "10m");
    assert_eq!(format_duration(std::time::Duration::from_secs(3599)), "59m");
}

#[test]
fn test_format_duration_hours() {
    assert_eq!(format_duration(std::time::Duration::from_secs(3600)), "1h");
    assert_eq!(format_duration(std::time::Duration::from_secs(7200)), "2h");
    assert_eq!(
        format_duration(std::time::Duration::from_secs(86400)),
        "24h"
    );
}

// Tests for frame byte constants
#[test]
fn test_frame_byte_constants() {
    assert_eq!(MSG_FRAME_PLAINTEXT, 0x00);
}

/// Messages carry no signature (the connection authenticates the peer, D5-2),
/// only the sender's clock. A timestamp more than 5 minutes off is refused.
#[test]
fn test_message_timestamp_window() {
    let mut message = timestamped(NetworkMessage::Ping { nonce: 9 });
    assert!(check_message_time(&message).is_ok());
    let bytes = bincode::serialize(&message).unwrap();
    let decoded: TimestampedMessage = bincode::deserialize(&bytes).unwrap();
    assert!(matches!(decoded.message, NetworkMessage::Ping { nonce: 9 }));

    let now = message.timestamp;
    message.timestamp = now + 301;
    assert!(check_message_time(&message).is_err());
    message.timestamp = now - 301;
    assert!(check_message_time(&message).is_err());
}

/// Peers parse as `IP:PORT` or `ID@IP:PORT` (D5-4), and print back the same way.
#[test]
fn test_parse_peer_with_and_without_a_pin() {
    let id = crate::types::Hash([0xab; 32]);
    let pinned = format!("{}@10.0.0.1:8080", hex::encode(id.0));
    let (addr, node_id) = parse_peer(&pinned).unwrap();
    assert_eq!(addr, "10.0.0.1:8080".parse::<SocketAddr>().unwrap());
    assert_eq!(node_id, Some(id));
    assert_eq!(format_peer(addr, node_id), pinned);
    assert_eq!(parse_peer(&format!("0x{}", pinned)).unwrap().1, Some(id));

    assert_eq!(parse_peer("10.0.0.1:8080").unwrap(), (addr, None));
    assert_eq!(format_peer(addr, None), "10.0.0.1:8080");

    assert!(parse_peer("abcd@10.0.0.1:8080").is_err(), "short ID");
    assert!(parse_peer(&format!("{}@10.0.0.1:8080", "zz".repeat(32))).is_err());
    assert!(parse_peer(&format!("{}@10.0.0.1", hex::encode(id.0))).is_err());
    assert!(parse_peer("10.0.0.1").is_err());
}

/// A pin from the config wins over the ID a saved peer proved before.
#[tokio::test]
async fn test_config_pin_wins_over_saved_pin() {
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
    let addr: SocketAddr = "10.0.0.2:8080".parse().unwrap();
    let (config, saved) = (crate::types::Hash([1; 32]), crate::types::Hash([2; 32]));

    network.pin_saved_peer(addr, saved).await;
    assert_eq!(network.pinned_node_id(addr).await, Some(saved));
    network.pin_peer(addr, config).await;
    network.pin_saved_peer(addr, saved).await;
    assert_eq!(network.pinned_node_id(addr).await, Some(config));
}

/// Gossip that arrives late is dropped without a penalty (the receiver may be the
/// one behind); gossip from a fast clock is still penalized, and only a fast
/// clock is docked for drift.
#[test]
fn test_late_gossip_is_not_the_senders_fault() {
    let now = 1_800_000_000;
    assert_eq!(gossip_time(now, now), GossipTime::InWindow);
    assert_eq!(gossip_time(now - 300, now), GossipTime::InWindow);
    assert_eq!(gossip_time(now + 300, now), GossipTime::InWindow);
    assert_eq!(gossip_time(now - 301, now), GossipTime::Stale);
    assert_eq!(gossip_time(now - 5_640, now), GossipTime::Stale);
    assert_eq!(gossip_time(now + 301, now), GossipTime::Ahead);

    assert_eq!(clock_drift_penalty(now - 290, now), None);
    assert_eq!(clock_drift_penalty(now + 120, now), None);
    assert_eq!(clock_drift_penalty(now + 121, now), Some(5.0));
    assert_eq!(clock_drift_penalty(now + 200, now), Some(10.0));
    assert_eq!(clock_drift_penalty(now + 290, now), Some(15.0));
}

// Tests for global peer limit constant
#[test]
#[allow(clippy::assertions_on_constants)]
fn test_global_max_total_peers_limit() {
    // Verify MAX_TOTAL_PEERS constant is defined and reasonable
    assert!(
        MAX_TOTAL_PEERS >= 100,
        "MAX_TOTAL_PEERS should be at least 100"
    );
    assert!(
        MAX_TOTAL_PEERS <= 5000,
        "MAX_TOTAL_PEERS should not exceed 5000"
    );
}

// Tests for PeerScore::eviction_score
#[test]
fn test_peer_score_eviction_score_default() {
    let score = PeerScore::default();
    assert_eq!(score.eviction_score(), 0); // 0 - 0 = 0
}

#[test]
fn test_peer_score_eviction_score_with_success() {
    let score = PeerScore {
        success_count: 5,
        ..PeerScore::default()
    };
    assert_eq!(score.eviction_score(), 5);
}

#[test]
fn test_peer_score_eviction_score_with_failure() {
    let score = PeerScore {
        failure_count: 3,
        ..PeerScore::default()
    };
    // failure is weighted 2x: 0 - (3 * 2) = -6
    assert_eq!(score.eviction_score(), -6);
}

#[test]
fn test_peer_score_eviction_score_mixed() {
    let score = PeerScore {
        success_count: 10,
        failure_count: 3,
        ..PeerScore::default()
    };
    // 10 - (3 * 2) = 4
    assert_eq!(score.eviction_score(), 4);
}

// Tests for PeerScore::reputation
#[test]
fn test_peer_score_reputation_default() {
    let score = PeerScore::default();
    // Default: no blocks, no latency data, no connection time
    // block_score = 0.5 * 50 = 25
    // delivery_bonus = 0
    // latency_bonus = 10 (neutral)
    // connection_bonus = 0 (new connection)
    // tx_penalty = 0
    // Expected: ~35
    let rep = score.reputation();
    assert!(
        rep >= 30.0 && rep <= 40.0,
        "Default reputation should be around 35, got {}",
        rep
    );
}

#[test]
fn test_peer_score_reputation_perfect_peer() {
    let score = PeerScore {
        blocks_delivered: 100,
        invalid_blocks: 0,
        invalid_txs: 0,
        latency_ms: Some(30), // Excellent latency
        // Simulate connection time by setting connected_at to the past
        // (we can't easily manipulate Instant, so we rely on other factors)
        ..PeerScore::default()
    };

    let rep = score.reputation();
    // Should be high due to valid blocks and good latency
    assert!(
        rep > 70.0,
        "Perfect peer should have high reputation, got {}",
        rep
    );
}

#[test]
fn test_peer_score_reputation_degrades_with_invalid_blocks() {
    let score = PeerScore {
        blocks_delivered: 10,
        invalid_blocks: 5, // 50% invalid
        ..PeerScore::default()
    };

    let rep = score.reputation();
    // block_score = 0.5 * 50 = 25 (reduced from 50)
    assert!(
        rep < 50.0,
        "Peer with 50% invalid blocks should have reduced reputation, got {}",
        rep
    );
}

#[test]
fn test_peer_score_reputation_invalid_blocks_heavy_penalty() {
    let score = PeerScore {
        blocks_delivered: 5,
        invalid_blocks: 5, // 100% invalid
        ..PeerScore::default()
    };

    let rep = score.reputation();
    // block_score = 0 * 50 = 0
    assert!(
        rep < 25.0,
        "Peer with 100% invalid blocks should have very low reputation, got {}",
        rep
    );
}

#[test]
fn test_peer_score_reputation_tx_penalty() {
    let score = PeerScore {
        blocks_delivered: 10, // Good block record
        invalid_txs: 50,      // Max invalid txs
        ..PeerScore::default()
    };

    let rep = score.reputation();
    let rep_no_tx_penalty = {
        let s = PeerScore {
            blocks_delivered: 10,
            ..PeerScore::default()
        };
        s.reputation()
    };

    assert!(
        rep < rep_no_tx_penalty,
        "Peer with invalid txs should have lower reputation"
    );
}

#[test]
fn test_peer_score_reputation_latency_tiers() {
    // Test excellent latency
    let score = PeerScore {
        blocks_delivered: 1,
        latency_ms: Some(30),
        ..PeerScore::default()
    };
    let rep_excellent = score.reputation();

    // Test good latency
    let score = PeerScore {
        blocks_delivered: 1,
        latency_ms: Some(80),
        ..PeerScore::default()
    };
    let rep_good = score.reputation();

    // Test poor latency
    let score = PeerScore {
        blocks_delivered: 1,
        latency_ms: Some(600),
        ..PeerScore::default()
    };
    let rep_poor = score.reputation();

    assert!(
        rep_excellent > rep_good,
        "Excellent latency should score higher than good"
    );
    assert!(
        rep_good > rep_poor,
        "Good latency should score higher than poor"
    );
}

#[test]
fn test_peer_score_reputation_clamped_to_100() {
    let score = PeerScore {
        blocks_delivered: 10000,
        invalid_blocks: 0,
        latency_ms: Some(10),
        // Even with extreme values, should not exceed 100
        ..PeerScore::default()
    };

    let rep = score.reputation();
    assert!(
        rep <= 100.0,
        "Reputation should be clamped to max 100, got {}",
        rep
    );
}

#[test]
fn test_peer_score_reputation_clamped_to_0() {
    let score = PeerScore {
        blocks_delivered: 1,
        invalid_blocks: 100, // Way more invalid than valid
        invalid_txs: 1000,   // Heavy tx penalty
        ..PeerScore::default()
    };

    let rep = score.reputation();
    assert!(
        rep >= 0.0,
        "Reputation should be clamped to min 0, got {}",
        rep
    );
}

// Tests for PeerScore::is_banned
#[test]
fn test_peer_score_is_banned_not_banned() {
    let score = PeerScore::default();
    assert!(!score.is_banned());
}

#[test]
fn test_peer_score_is_banned_temporarily() {
    let score = PeerScore {
        // Set ban to expire in the future
        banned_until: Some(Instant::now() + std::time::Duration::from_secs(3600)),
        ..PeerScore::default()
    };
    assert!(score.is_banned());
}

#[test]
fn test_peer_score_is_banned_expired() {
    let score = PeerScore {
        // Set ban to have expired in the past
        banned_until: Some(Instant::now() - std::time::Duration::from_secs(1)),
        ..PeerScore::default()
    };
    assert!(!score.is_banned());
}

// Tests for subnet diversity
#[test]
fn test_subnet_prefix_extraction() {
    // Test IPv4 address
    let addr: SocketAddr = "192.168.1.1:8080".parse().unwrap();
    let prefix = subnet_prefix_16(&addr);
    assert_eq!(prefix, Some([192, 168]));

    // Test another IPv4 address
    let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let prefix = subnet_prefix_16(&addr);
    assert_eq!(prefix, Some([10, 0]));

    // Test IPv6 address (should return None)
    let addr: SocketAddr = "[::1]:8080".parse().unwrap();
    let prefix = subnet_prefix_16(&addr);
    assert_eq!(prefix, None);
}

#[test]
fn test_subnet_prefix_localhost_exempt() {
    // Localhost (127.0.0.1) should be exempt from subnet limits
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let prefix = subnet_prefix_16(&addr);
    assert_eq!(prefix, None);

    // Any 127.x.x.x address should be exempt
    let addr: SocketAddr = "127.0.1.1:8080".parse().unwrap();
    let prefix = subnet_prefix_16(&addr);
    assert_eq!(prefix, None);
}

#[test]
fn test_max_peers_per_subnet_constant() {
    // Verify the constant is set to expected value
    assert_eq!(MAX_PEERS_PER_SUBNET_16, 10);
}

#[test]
fn test_log_peer_diversity_stats() {
    let addr = |a: u8, b: u8, c: u8| SocketAddr::from(([a, b, c, 1], 30480));
    // Diverse peers: no subnet holds more than half.
    let diverse = [
        addr(192, 168, 1),
        addr(192, 168, 2),
        addr(10, 0, 1),
        addr(10, 0, 2),
        addr(172, 16, 1),
    ];
    assert_eq!(dominant_subnet(&diverse), None);
    log_peer_diversity(&diverse);

    // All from one subnet.
    let same: Vec<SocketAddr> = (1..=5).map(|c| addr(192, 168, c)).collect();
    assert_eq!(dominant_subnet(&same), Some(([192, 168], 100.0)));
    log_peer_diversity(&same);

    // No peers.
    assert_eq!(dominant_subnet(&[]), None);
    log_peer_diversity(&[]);
}

/// The share comes from the connected peers only, so it never passes 100%. The
/// subnet counts kept for the limit also hold a place for a dial in progress, and
/// dividing those by the connected peers gave 200% while two nodes dialled each other.
#[test]
fn test_peer_diversity_share_never_passes_100_percent() {
    let one = [SocketAddr::from(([203, 0, 113, 7], 30480))];
    assert_eq!(dominant_subnet(&one), Some(([203, 0], 100.0)));
    let two = [one[0], SocketAddr::from(([198, 51, 100, 7], 30480))];
    assert_eq!(dominant_subnet(&two), None);
}

/// After start the network compares peers' blocks with the loaded chain's tip, not
/// with 0, so a restart does not log a partition as wide as the chain.
#[tokio::test]
async fn test_start_loads_the_local_tip_height() {
    use crate::blockchain::BlockHeader;
    use crate::types::StreamType;
    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
    let genesis = Block::new(header.clone(), vec![]);
    let mut first = header;
    first.parent_hashes = vec![genesis.hash];
    first.block_number = 1;
    first.cumulative_work = 8;
    for block in [genesis, Block::new(first, vec![])] {
        chain
            .write()
            .await
            .add_block_unchecked(block)
            .await
            .unwrap();
    }
    let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
    assert_eq!(network.local_tip_height.load(Ordering::Relaxed), 0);
    network.load_local_tip_height().await;
    assert_eq!(network.local_tip_height.load(Ordering::Relaxed), 1);
}

/// A block this node mined moves the tip height, so the next block from a peer is
/// not compared with the last peer block. A relayed block leaves it to the receive
/// path, and an older own block does not lower it.
#[tokio::test]
async fn test_an_own_block_moves_the_local_tip_height() {
    use crate::blockchain::BlockHeader;
    use crate::types::StreamType;
    let network = NetworkManager::new(
        Arc::new(RwLock::new(Blockchain::new())),
        "127.0.0.1:0".parse().unwrap(),
    );
    let block_at = |number: u64| {
        let mut header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        header.block_number = number;
        Block::new(header, vec![])
    };
    let tip = || network.local_tip_height.load(Ordering::Relaxed);

    network.broadcast_block(&block_at(7), false).await.unwrap();
    assert_eq!(tip(), 0);
    network.broadcast_block(&block_at(12), true).await.unwrap();
    assert_eq!(tip(), 12);
    network.broadcast_block(&block_at(9), true).await.unwrap();
    assert_eq!(tip(), 12);
}

// Tests for slot calculation (eclipse attack prevention)
#[test]
fn test_slot_calculation() {
    // Test with typical peer count
    assert_eq!(outbound_slots(50), 35); // 70% of 50
    assert_eq!(inbound_slots(50), 15); // 30% of 50

    // Test with small peer count
    assert_eq!(outbound_slots(10), 7); // 70% of 10
    assert_eq!(inbound_slots(10), 3); // 30% of 10

    // Test with 100 peers
    assert_eq!(outbound_slots(100), 70); // 70% of 100
    assert_eq!(inbound_slots(100), 30); // 30% of 100
}

#[test]
fn test_slot_calculation_edge_cases() {
    // Test with 1 peer - should still allocate 70% to outbound
    assert_eq!(outbound_slots(1), 0); // 0.7 rounded down
    assert_eq!(inbound_slots(1), 1); // 1 - 0 = 1

    // Test with 3 peers
    assert_eq!(outbound_slots(3), 2); // 2.1 rounded down
    assert_eq!(inbound_slots(3), 1); // 3 - 2 = 1

    // Test with very large peer count
    assert_eq!(outbound_slots(1000), 700);
    assert_eq!(inbound_slots(1000), 300);
}

#[test]
fn test_connection_type_enum() {
    // Test that ConnectionType enum works correctly
    assert_eq!(ConnectionType::Inbound, ConnectionType::Inbound);
    assert_eq!(ConnectionType::Outbound, ConnectionType::Outbound);
    assert_ne!(ConnectionType::Inbound, ConnectionType::Outbound);
}

/// Peer exchange passes a private address only between private peers. On the
/// 2026-12-05 run across real hosts, a node behind NAT advertised its Docker
/// address 172.17.0.2, peers shared it, and a public node kept dialling it.
#[test]
fn test_peer_exchange_keeps_private_addresses_local() {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    let public_peer = a("5.6.7.8:30480");
    let docker = a("172.17.0.2:30480");

    // Private and loopback addresses are not shared with or taken from public peers.
    for private in [
        "172.17.0.2:30480",
        "10.1.2.3:8080",
        "192.168.1.5:8080",
        "127.0.0.1:8080",
        "100.64.0.9:8080",
        "169.254.1.1:8080",
        "0.0.0.0:8080",
        "[::1]:8080",
        "[fd00::5]:8080",
        "[fe80::1]:8080",
        "[::ffff:10.0.0.1]:8080",
    ] {
        assert!(
            !peer_exchange_allows(&a(private), &public_peer),
            "{private}"
        );
    }
    // Between private peers (a local Docker network or localhost test) they are.
    assert!(peer_exchange_allows(&docker, &a("172.17.0.3:51000")));
    assert!(peer_exchange_allows(
        &a("127.0.0.1:8081"),
        &a("127.0.0.1:8080")
    ));
    // Addresses no node listens on go nowhere, not even between private peers.
    for undialable in [
        "0.0.0.0:8080",
        "[::]:8080",
        "255.255.255.255:8080",
        "224.0.0.1:8080",
        "[ff02::1]:8080",
        "172.17.0.4:0",
        "9.8.7.6:0",
    ] {
        assert!(
            !peer_exchange_allows(&a(undialable), &docker),
            "{undialable}"
        );
        assert!(
            !peer_exchange_allows(&a(undialable), &public_peer),
            "{undialable}"
        );
    }
    // Public addresses go everywhere.
    assert!(peer_exchange_allows(&a("9.8.7.6:30480"), &public_peer));
    assert!(peer_exchange_allows(&a("9.8.7.6:30480"), &docker));
    assert!(peer_exchange_allows(&a("[2001:db9::1]:8080"), &public_peer));
}

// Tests for peer exchange subnet diversity (Task #220)
#[test]
fn test_peer_exchange_subnet_diversity_sorting() {
    use std::collections::HashMap;

    // Simulate subnet counts (existing peers)
    let mut subnet_counts: HashMap<[u8; 2], usize> = HashMap::new();
    subnet_counts.insert([192, 168], 2); // 2 peers from 192.168.x.x (almost saturated)
    subnet_counts.insert([10, 0], 1); // 1 peer from 10.0.x.x
                                      // 172.16.x.x has 0 peers (new subnet)

    // Create test peer addresses
    let new_peer_192: SocketAddr = "192.168.5.1:8080".parse().unwrap(); // Saturated subnet (2 peers)
    let new_peer_10: SocketAddr = "10.0.5.1:8080".parse().unwrap(); // Has 1 peer
    let new_peer_172: SocketAddr = "172.16.5.1:8080".parse().unwrap(); // New subnet (0 peers)
    let new_peer_v6: SocketAddr = "[::1]:8080".parse().unwrap(); // IPv6 (exempt)

    // Test sorting key calculation
    let key_192 = if let Some(prefix) = subnet_prefix_16(&new_peer_192) {
        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
        if count >= MAX_PEERS_PER_SUBNET_16 {
            usize::MAX
        } else {
            count
        }
    } else {
        0
    };

    let key_10 = if let Some(prefix) = subnet_prefix_16(&new_peer_10) {
        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
        if count >= MAX_PEERS_PER_SUBNET_16 {
            usize::MAX
        } else {
            count
        }
    } else {
        0
    };

    let key_172 = if let Some(prefix) = subnet_prefix_16(&new_peer_172) {
        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
        if count >= MAX_PEERS_PER_SUBNET_16 {
            usize::MAX
        } else {
            count
        }
    } else {
        0
    };

    let key_v6 = if let Some(prefix) = subnet_prefix_16(&new_peer_v6) {
        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
        if count >= MAX_PEERS_PER_SUBNET_16 {
            usize::MAX
        } else {
            count
        }
    } else {
        0
    };

    // Verify sorting priorities
    assert_eq!(
        key_192, 2,
        "192.168 subnet should have key 2 (2 existing peers)"
    );
    assert_eq!(key_10, 1, "10.0 subnet should have key 1 (1 existing peer)");
    assert_eq!(
        key_172, 0,
        "172.16 subnet should have key 0 (0 existing peers)"
    );
    assert_eq!(key_v6, 0, "IPv6 should have key 0 (exempt)");

    // Lower key = higher priority, so order should be: 172.16 (0), 10.0 (1), 192.168 (2)
    assert!(
        key_172 < key_10,
        "New subnet should have higher priority than subnet with 1 peer"
    );
    assert!(
        key_10 < key_192,
        "Subnet with 1 peer should have higher priority than subnet with 2 peers"
    );
}

#[test]
fn test_peer_exchange_saturated_subnet_skipping() {
    use std::collections::HashMap;

    // Simulate a saturated subnet (3 peers already)
    let mut subnet_counts: HashMap<[u8; 2], usize> = HashMap::new();
    subnet_counts.insert([192, 168], MAX_PEERS_PER_SUBNET_16); // Saturated

    let saturated_peer: SocketAddr = "192.168.5.1:8080".parse().unwrap();

    // Verify saturated subnet detection
    let should_skip = if let Some(prefix) = subnet_prefix_16(&saturated_peer) {
        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
        count >= MAX_PEERS_PER_SUBNET_16
    } else {
        false
    };

    assert!(should_skip, "Peer from saturated subnet should be skipped");

    // Test non-saturated subnet
    subnet_counts.insert([10, 0], 1); // Not saturated
    let non_saturated_peer: SocketAddr = "10.0.5.1:8080".parse().unwrap();

    let should_skip_non_sat = if let Some(prefix) = subnet_prefix_16(&non_saturated_peer) {
        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
        count >= MAX_PEERS_PER_SUBNET_16
    } else {
        false
    };

    assert!(
        !should_skip_non_sat,
        "Peer from non-saturated subnet should not be skipped"
    );
}

/// A peer list is called suspicious only when one /16 holds more than half of it and
/// at least three addresses. In a small network an honest peer knows one or two, so a
/// list of one address used to be reported every time.
#[test]
fn test_sybil_signal_detection() {
    let crowded = |addrs: &[&str]| {
        let peers: Vec<SocketAddr> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        crowded_subnet(&peers)
    };
    let (a, b, c) = ("192.168.1.1:80", "192.168.2.1:80", "192.168.3.1:80");
    let (d, e) = ("10.0.1.1:80", "172.16.1.1:80");

    assert_eq!(crowded(&[a, b, c, d]), Some(([192, 168], 3)));
    assert_eq!(crowded(&[a, b, c]), Some(([192, 168], 3)));
    assert_eq!(crowded(&[a, d, e, b]), None, "exactly half");
    assert_eq!(crowded(&[a]), None, "one address");
    assert_eq!(crowded(&[a, b]), None, "two addresses");
    assert_eq!(crowded(&[]), None);
}

/// Peers take turns at being asked for addresses. The first in the set used to be asked
/// every round, and the others never.
#[test]
fn test_peers_take_turns_at_being_asked() {
    let peer = |n: u8| SocketAddr::from(([10, 0, 0, n], 80));
    let mut asked = HashSet::new();
    let mut round = |connected: &[SocketAddr]| next_peer_to_ask(connected, &mut asked);
    let three = [peer(1), peer(2), peer(3)];

    for _ in 0..2 {
        let turns: HashSet<_> = (0..3).filter_map(|_| round(&three)).collect();
        assert_eq!(turns.len(), 3, "each peer has one turn in three rounds");
    }

    // One that leaves gives up its turn, and a new one gets one.
    assert_eq!(round(&three), Some(peer(1)));
    assert_eq!(round(&[peer(2), peer(4)]), Some(peer(2)));
    assert_eq!(round(&[peer(2), peer(4)]), Some(peer(4)));
    assert_eq!(round(&[]), None);
}

#[test]
fn test_request_peers_diversity_selection() {
    use std::collections::HashMap;

    // Simulate grouping peers by subnet
    let mut peers_by_subnet: HashMap<Option<[u8; 2]>, Vec<String>> = HashMap::new();

    // Add peers from different subnets
    peers_by_subnet
        .entry(Some([192, 168]))
        .or_default()
        .push("192.168.1.1:8080".to_string());
    peers_by_subnet
        .entry(Some([192, 168]))
        .or_default()
        .push("192.168.2.1:8080".to_string());
    peers_by_subnet
        .entry(Some([192, 168]))
        .or_default()
        .push("192.168.3.1:8080".to_string());
    peers_by_subnet
        .entry(Some([10, 0]))
        .or_default()
        .push("10.0.1.1:8080".to_string());
    peers_by_subnet
        .entry(Some([10, 0]))
        .or_default()
        .push("10.0.2.1:8080".to_string());
    peers_by_subnet
        .entry(Some([172, 16]))
        .or_default()
        .push("172.16.1.1:8080".to_string());
    peers_by_subnet
        .entry(None)
        .or_default()
        .push("[::1]:8080".to_string()); // IPv6

    // Select peers using round-robin through subnets
    let mut peer_list: Vec<String> = Vec::new();
    let max_peers_to_share = 20;

    let special_peers = peers_by_subnet.remove(&None).unwrap_or_default();
    let mut subnet_entries: Vec<(Option<[u8; 2]>, Vec<String>)> =
        peers_by_subnet.into_iter().collect();

    // Add IPv6/localhost peers first
    for peer in special_peers {
        if peer_list.len() >= max_peers_to_share {
            break;
        }
        peer_list.push(peer);
    }

    // Round-robin through subnets
    let mut round = 0;
    while peer_list.len() < max_peers_to_share {
        let mut added_in_round = 0;
        for (_, peers_in_subnet) in &mut subnet_entries {
            if peer_list.len() >= max_peers_to_share {
                break;
            }
            if round < peers_in_subnet.len() {
                peer_list.push(peers_in_subnet[round].clone());
                added_in_round += 1;
            }
        }
        if added_in_round == 0 {
            break;
        }
        round += 1;
    }

    // Verify diversity: should have at least one peer from each subnet before duplicates
    let subnet_192_count = peer_list
        .iter()
        .filter(|p| p.starts_with("192.168"))
        .count();
    let subnet_10_count = peer_list.iter().filter(|p| p.starts_with("10.0")).count();
    let subnet_172_count = peer_list.iter().filter(|p| p.starts_with("172.16")).count();
    let ipv6_count = peer_list.iter().filter(|p| p.starts_with('[')).count();

    // With round-robin, we should get: IPv6 (1), then 192.168.1.1, 10.0.1.1, 172.16.1.1,
    // then 192.168.2.1, 10.0.2.1, then 192.168.3.1 = 7 total
    assert_eq!(peer_list.len(), 7, "Should have 7 peers total");
    assert!(
        subnet_172_count >= 1,
        "Should have at least 1 peer from 172.16 subnet"
    );
    assert!(
        subnet_10_count >= 1,
        "Should have at least 1 peer from 10.0 subnet"
    );
    assert!(
        subnet_192_count >= 1,
        "Should have at least 1 peer from 192.168 subnet"
    );
    assert_eq!(ipv6_count, 1, "Should have 1 IPv6 peer");
}

#[test]
fn test_freshness_scoring_stale_blocks() {
    let mut score = PeerScore::default();

    // Simulate a peer sending mostly stale blocks (200 behind tip)
    for _ in 0..8 {
        score.stale_blocks = score.stale_blocks.saturating_add(1);
    }
    for _ in 0..2 {
        score.fresh_blocks = score.fresh_blocks.saturating_add(1);
    }
    score.blocks_delivered = 10;

    // With 80% stale blocks, reputation should be significantly penalized
    let reputation = score.reputation();

    // A peer with 80% stale blocks should have lower reputation than neutral (55)
    // Note: Various bonuses (delivery, latency, connection) can offset the stale penalty
    assert!(
        reputation < 55.0,
        "Peer with 80% stale blocks should have reputation < 55, got {}",
        reputation
    );

    // Verify freshness ratio calculation
    let freshness_ratio = score.freshness_ratio();
    assert!(
        (freshness_ratio - 0.2).abs() < 0.01,
        "Freshness ratio should be 0.2, got {}",
        freshness_ratio
    );

    // Verify high stale ratio detection
    assert!(
        score.has_high_stale_ratio(),
        "Peer with 80% stale blocks should have high stale ratio"
    );
}

#[test]
fn test_freshness_scoring_fresh_blocks() {
    let mut score = PeerScore::default();

    // Simulate a peer sending mostly fresh blocks
    for _ in 0..9 {
        score.fresh_blocks = score.fresh_blocks.saturating_add(1);
    }
    for _ in 0..1 {
        score.stale_blocks = score.stale_blocks.saturating_add(1);
    }
    score.blocks_delivered = 10;

    // With 90% fresh blocks, reputation should be good
    let reputation = score.reputation();

    // A peer with 90% fresh blocks should have reputation >= 50
    assert!(
        reputation >= 50.0,
        "Peer with 90% fresh blocks should have reputation >= 50, got {}",
        reputation
    );

    // Verify freshness ratio calculation
    let freshness_ratio = score.freshness_ratio();
    assert!(
        (freshness_ratio - 0.9).abs() < 0.01,
        "Freshness ratio should be 0.9, got {}",
        freshness_ratio
    );

    // Verify high stale ratio detection (should be false)
    assert!(
        !score.has_high_stale_ratio(),
        "Peer with 10% stale blocks should not have high stale ratio"
    );
}

#[test]
fn test_novelty_ratio_calculation() {
    let mut score = PeerScore::default();

    // 8 novel + 2 duplicate = 80% novelty
    for _ in 0..8 {
        score.novel_blocks = score.novel_blocks.saturating_add(1);
    }
    for _ in 0..2 {
        score.duplicate_blocks = score.duplicate_blocks.saturating_add(1);
    }
    score.blocks_delivered = 10;

    // Verify novelty ratio calculation
    let novelty_ratio = score.novelty_ratio();
    assert!(
        (novelty_ratio - 0.8).abs() < 0.01,
        "Novelty ratio should be 0.8, got {}",
        novelty_ratio
    );

    // High novelty peer should not have low novelty ratio
    assert!(
        !score.has_low_novelty_ratio(),
        "Peer with 80% novelty should not have low novelty ratio"
    );
}

#[test]
fn test_low_novelty_peer_deprioritized() {
    // 1 novel + 9 duplicate = 10% novelty (just at threshold)
    let mut score = PeerScore {
        novel_blocks: 1,
        duplicate_blocks: 9,
        blocks_delivered: 10,
        ..PeerScore::default()
    };

    // Verify novelty ratio
    let novelty_ratio = score.novelty_ratio();
    assert!(
        (novelty_ratio - 0.1).abs() < 0.01,
        "Novelty ratio should be 0.1, got {}",
        novelty_ratio
    );

    // Peer with 10% novelty should have low novelty ratio (at threshold)
    assert!(
        !score.has_low_novelty_ratio(),
        "Peer with exactly 10% novelty should not be flagged (< 10%)"
    );

    // Now test below threshold
    score.novel_blocks = 0;
    score.duplicate_blocks = 10;

    assert!(
        score.has_low_novelty_ratio(),
        "Peer with 0% novelty should have low novelty ratio"
    );
}

#[test]
fn test_combined_reputation_score() {
    // Test peer with good freshness but poor novelty
    let score1 = PeerScore {
        fresh_blocks: 9,
        stale_blocks: 1,
        novel_blocks: 2,
        duplicate_blocks: 8,
        blocks_delivered: 10,
        ..PeerScore::default()
    };

    let rep1 = score1.reputation();

    // Test peer with poor freshness but good novelty
    let score2 = PeerScore {
        fresh_blocks: 2,
        stale_blocks: 8,
        novel_blocks: 9,
        duplicate_blocks: 1,
        blocks_delivered: 10,
        ..PeerScore::default()
    };

    let rep2 = score2.reputation();

    // Test peer with both good freshness and novelty
    let score3 = PeerScore {
        fresh_blocks: 9,
        stale_blocks: 1,
        novel_blocks: 9,
        duplicate_blocks: 1,
        blocks_delivered: 10,
        ..PeerScore::default()
    };

    let rep3 = score3.reputation();

    // Peer with both good metrics should have highest reputation
    assert!(
        rep3 > rep1,
        "Peer with good freshness+novelty should beat good freshness only"
    );
    assert!(
        rep3 > rep2,
        "Peer with good freshness+novelty should beat good novelty only"
    );

    // Verify the differences are meaningful
    assert!(
        rep3 - rep1 > 5.0,
        "Difference between combined good and freshness-only should be significant"
    );
    assert!(
        rep3 - rep2 > 5.0,
        "Difference between combined good and novelty-only should be significant"
    );
}

#[test]
fn test_freshness_insufficient_samples() {
    // Only 5 blocks total (below FRESHNESS_MIN_SAMPLE_SIZE of 10)
    let mut score = PeerScore {
        stale_blocks: 4,
        fresh_blocks: 1,
        blocks_delivered: 5,
        ..PeerScore::default()
    };

    // Should not trigger high stale ratio with insufficient samples
    assert!(
        !score.has_high_stale_ratio(),
        "Should not flag high stale ratio with insufficient samples"
    );

    // Freshness adjustment should be 0 with insufficient samples
    // (reputation should not be penalized yet)
    let _reputation = score.reputation();

    // Add more blocks to reach threshold
    score.stale_blocks = 8;
    score.fresh_blocks = 2;
    score.blocks_delivered = 10;

    // Now should trigger
    assert!(
        score.has_high_stale_ratio(),
        "Should flag high stale ratio with sufficient samples"
    );
}

#[test]
fn test_novelty_insufficient_samples() {
    // Only 5 blocks total (below NOVELTY_MIN_SAMPLE_SIZE of 10)
    let mut score = PeerScore {
        novel_blocks: 0,
        duplicate_blocks: 5,
        blocks_delivered: 5,
        ..PeerScore::default()
    };

    // Should not trigger low novelty with insufficient samples
    assert!(
        !score.has_low_novelty_ratio(),
        "Should not flag low novelty with insufficient samples"
    );

    // Add more blocks to reach threshold
    score.novel_blocks = 0;
    score.duplicate_blocks = 10;
    score.blocks_delivered = 10;

    // Now should trigger
    assert!(
        score.has_low_novelty_ratio(),
        "Should flag low novelty with sufficient samples"
    );
}

#[test]
fn test_last_block_height_delta() {
    // Simulate receiving a block 50 behind tip (fresh)
    let mut score = PeerScore {
        last_block_height_delta: 50,
        fresh_blocks: 1,
        ..PeerScore::default()
    };

    assert_eq!(
        score.last_block_height_delta, 50,
        "Last block height delta should be 50"
    );
    assert!(
        !score.has_high_stale_ratio(),
        "Single fresh block should not trigger high stale ratio"
    );

    // Simulate receiving a block 150 behind tip (stale)
    score.last_block_height_delta = 150;
    score.stale_blocks = 1;

    assert_eq!(
        score.last_block_height_delta, 150,
        "Last block height delta should be 150"
    );
}

// ==================== Jaccard Similarity Tests ====================

#[test]
fn test_jaccard_similarity_identical() {
    let a: HashSet<SocketAddr> = vec!["1.1.1.1:8000", "2.2.2.2:8000", "3.3.3.3:8000"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let b = a.clone();
    assert!(
        (jaccard_similarity(&a, &b) - 1.0).abs() < 0.001,
        "Identical sets should have similarity 1.0"
    );
}

#[test]
fn test_jaccard_similarity_disjoint() {
    let a: HashSet<SocketAddr> = vec!["1.1.1.1:8000"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let b: HashSet<SocketAddr> = vec!["2.2.2.2:8000"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert!(
        (jaccard_similarity(&a, &b) - 0.0).abs() < 0.001,
        "Disjoint sets should have similarity 0.0"
    );
}

#[test]
fn test_jaccard_similarity_partial() {
    // 9 shared + 1 unique each = 9/11 ≈ 0.818
    let shared: Vec<&str> = (1..=9)
        .map(|i| match i {
            1 => "1.1.1.1:8000",
            2 => "2.2.2.2:8000",
            3 => "3.3.3.3:8000",
            4 => "4.4.4.4:8000",
            5 => "5.5.5.5:8000",
            6 => "6.6.6.6:8000",
            7 => "7.7.7.7:8000",
            8 => "8.8.8.8:8000",
            _ => "9.9.9.9:8000",
        })
        .collect();

    let mut a: HashSet<SocketAddr> = shared.iter().map(|s| s.parse().unwrap()).collect();
    a.insert("10.10.10.10:8000".parse().unwrap()); // Unique to a

    let mut b: HashSet<SocketAddr> = shared.iter().map(|s| s.parse().unwrap()).collect();
    b.insert("11.11.11.11:8000".parse().unwrap()); // Unique to b

    let similarity = jaccard_similarity(&a, &b);
    // 9 shared / 11 total = 0.818...
    assert!(
        (similarity - 9.0 / 11.0).abs() < 0.001,
        "Partial overlap should be ~0.818, got {}",
        similarity
    );
    assert!(
        similarity > JACCARD_WARNING_THRESHOLD,
        "{} should be > 0.8 warning threshold",
        similarity
    );
}

#[test]
fn test_jaccard_similarity_empty() {
    let a: HashSet<SocketAddr> = HashSet::new();
    let b: HashSet<SocketAddr> = HashSet::new();
    assert!(
        (jaccard_similarity(&a, &b) - 0.0).abs() < 0.001,
        "Two empty sets should have similarity 0.0"
    );
}

#[test]
fn test_jaccard_similarity_one_empty() {
    let a: HashSet<SocketAddr> = vec!["1.1.1.1:8000", "2.2.2.2:8000"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let b: HashSet<SocketAddr> = HashSet::new();
    assert!(
        (jaccard_similarity(&a, &b) - 0.0).abs() < 0.001,
        "One empty set should have similarity 0.0"
    );
}

#[test]
fn test_sybil_detection_cross_subnet() {
    // Two peers from different /16 with >90% overlap should trigger strong signal
    let peer_list: HashSet<SocketAddr> = (1..=10)
        .map(|i| format!("{}.{}.1.1:8000", i, i).parse().unwrap())
        .collect();

    // Same list from different peer
    let same_list = peer_list.clone();

    let similarity = jaccard_similarity(&peer_list, &same_list);
    assert!(
        similarity > JACCARD_SYBIL_THRESHOLD,
        "Identical lists should trigger strong Sybil signal"
    );
}

#[test]
fn test_same_subnet_no_sybil_flag() {
    // Two peers from same /16 with high overlap should NOT trigger (expected behavior)
    // This test verifies the logic that same-subnet peers are exempt
    // The actual subnet comparison is done in the handler, not in jaccard_similarity
    // Here we just verify the similarity calculation works correctly

    let a: HashSet<SocketAddr> = vec!["192.168.1.1:8000", "192.168.1.2:8000", "192.168.1.3:8000"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let b: HashSet<SocketAddr> = vec!["192.168.1.1:8000", "192.168.1.2:8000", "192.168.1.4:8000"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

    let similarity = jaccard_similarity(&a, &b);
    // 2 shared / 4 total = 0.5
    assert!(
        (similarity - 0.5).abs() < 0.001,
        "Same-subnet peers should still calculate similarity correctly"
    );
}

#[test]
fn test_adaptive_fanout_stale_block() {
    // Test that stale blocks (>10 blocks behind tip) get doubled fanout
    // When local_tip = 100 and block_height = 80, block is 20 blocks behind = stale
    let local_tip: u64 = 100;
    let block_height: u64 = 80;
    let is_stale = local_tip.saturating_sub(block_height) > 10;

    assert!(
        is_stale,
        "Block 20 blocks behind should be considered stale"
    );

    // Test fanout calculation for stale blocks
    let peer_count: usize = 100;
    let base_fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);
    let fanout = if is_stale {
        std::cmp::min(peer_count, base_fanout * 2)
    } else {
        base_fanout
    };

    // base_fanout = sqrt(100) = 10
    // stale fanout = min(100, 10 * 2) = 20
    assert_eq!(base_fanout, 10, "Base fanout should be sqrt(100) = 10");
    assert_eq!(fanout, 20, "Stale block should get doubled fanout = 20");
}

#[test]
fn test_adaptive_fanout_fresh_block() {
    // Test that fresh blocks (within 10 blocks of tip) get normal fanout
    let local_tip: u64 = 100;
    let block_height: u64 = 95;
    let is_stale = local_tip.saturating_sub(block_height) > 10;

    assert!(
        !is_stale,
        "Block 5 blocks behind should NOT be considered stale"
    );

    let peer_count: usize = 100;
    let base_fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);
    let fanout = if is_stale {
        std::cmp::min(peer_count, base_fanout * 2)
    } else {
        base_fanout
    };

    assert_eq!(fanout, base_fanout, "Fresh block should get normal fanout");
}

#[test]
fn test_bandwidth_tracking() {
    // Test that PeerScore correctly tracks bandwidth
    let mut score = PeerScore::default();

    // Initial state
    assert_eq!(score.bytes_sent, 0);
    assert_eq!(score.bytes_received, 0);

    // Simulate sending and receiving data
    score.bytes_sent = 1000;
    score.bytes_received = 500;

    assert_eq!(score.bytes_sent, 1000);
    assert_eq!(score.bytes_received, 500);

    // Test reset
    score.reset_bandwidth_counters();
    assert_eq!(score.bytes_sent, 0);
    assert_eq!(score.bytes_received, 0);
}

#[test]
fn test_bandwidth_efficiency_calculation() {
    // Test bandwidth efficiency formula: novelty_ratio * bytes_received / (bytes_sent + 1)
    let mut score = PeerScore::default();

    // Case 1: No data - should use default novelty ratio (0.5)
    // efficiency = 0.5 * 0 / 1 = 0
    let eff = score.bandwidth_efficiency();
    assert!(
        (eff - 0.0).abs() < 0.001,
        "Zero bandwidth should give zero efficiency"
    );

    // Case 2: Good novelty (80%), received more than sent (good)
    score.novel_blocks = 80;
    score.duplicate_blocks = 20; // novelty_ratio = 80/100 = 0.8
    score.bytes_sent = 100;
    score.bytes_received = 200;
    // efficiency = 0.8 * 200 / 100 = 1.6
    let eff = score.bandwidth_efficiency();
    assert!(
        (eff - 1.6).abs() < 0.001,
        "Good ratio should give efficiency 1.6, got {}",
        eff
    );

    // Case 3: Poor novelty (20%), sent more than received (bad)
    let score2 = PeerScore {
        novel_blocks: 20,
        duplicate_blocks: 80, // novelty_ratio = 20/100 = 0.2
        bytes_sent: 200,
        bytes_received: 100,
        ..PeerScore::default()
    };
    // efficiency = 0.2 * 100 / 200 = 0.1
    let eff2 = score2.bandwidth_efficiency();
    assert!(
        (eff2 - 0.1).abs() < 0.001,
        "Poor ratio should give efficiency 0.1, got {}",
        eff2
    );
}

// Tests for capability enforcement
#[test]
fn test_meets_required_capabilities_full() {
    // A node advertising all capabilities always passes
    assert!(meets_required_capabilities(LOCAL_CAPABILITIES));
}

#[test]
fn test_meets_required_capabilities_minimum() {
    // Exactly the required set passes
    assert!(meets_required_capabilities(REQUIRED_CAPABILITIES));
}

#[test]
fn test_meets_required_capabilities_superset() {
    // Extra capability bits beyond required still pass
    assert!(meets_required_capabilities(
        REQUIRED_CAPABILITIES | CAP_ML_KEM_768 | CAP_COMPACT_BLOCKS
    ));
}

#[test]
fn test_meets_required_capabilities_missing_argon2d() {
    // Missing CAP_ARGON2D_POW: cannot validate Stream B blocks
    let caps = REQUIRED_CAPABILITIES & !CAP_ARGON2D_POW;
    assert!(!meets_required_capabilities(caps));
}

#[test]
fn test_b3memhash_only_peer_is_refused() {
    // A node from before the Argon2d switch advertises the retired B3MemHash bit.
    let old_node = CAP_BLAKE3_POW | CAP_B3MEMHASH | CAP_COMPACT_BLOCKS;
    assert!(!meets_required_capabilities(old_node));
}

/// D-1: a node of an earlier era advertises everything a current node needs
/// except the current era's bit, and is refused at the handshake: era 2
/// (testnet13) had no era bit, era 3 (testnet14) sends only its own.
#[test]
fn test_previous_era_peer_is_refused() {
    let era_2 =
        CAP_BLAKE3_POW | CAP_ARGON2D_POW | CAP_DILITHIUM3 | CAP_SPHINCS_PLUS | CAP_COMPACT_BLOCKS;
    let era_3 = era_2 | CAP_NETWORK_ERA_3;
    assert!(!meets_required_capabilities(era_2));
    assert!(!meets_required_capabilities(era_3));
    assert!(meets_required_capabilities(era_2 | CAP_NETWORK_ERA_4));
}

#[test]
fn test_meets_required_capabilities_missing_blake3() {
    // Missing CAP_BLAKE3_POW — cannot validate Stream A/C blocks
    let caps = REQUIRED_CAPABILITIES & !CAP_BLAKE3_POW;
    assert!(!meets_required_capabilities(caps));
}

#[test]
fn test_meets_required_capabilities_zero() {
    // Old node advertising no capabilities is rejected
    assert!(!meets_required_capabilities(0));
}

#[test]
fn test_required_capabilities_subset_of_local() {
    // REQUIRED must be a strict subset of what we ourselves advertise
    assert_eq!(
        LOCAL_CAPABILITIES & REQUIRED_CAPABILITIES,
        REQUIRED_CAPABILITIES,
        "LOCAL_CAPABILITIES must include all REQUIRED_CAPABILITIES"
    );
}

/// R-5: the era, its chain ID and its capability bit live in three constants
/// that must be bumped together (`types::NETWORK_ERA`, `types::DEFAULT_CHAIN_ID`,
/// the era bit in `REQUIRED_CAPABILITIES`). The table ties them, so a bump that
/// misses one of them fails here.
#[test]
fn test_era_constants_move_together() {
    use crate::types::{DEFAULT_CHAIN_ID, NETWORK_ERA};

    // (era, chain ID, era capability bit). Add a row when NETWORK_ERA is bumped.
    // Eras 1 and 2 shared chain ID 11567 and had no era bit (D-1 came with era 3).
    const ERAS: [(u32, u64, u32); 4] = [
        (1, 11567, 0),
        (2, 11567, 0),
        (3, 11568, CAP_NETWORK_ERA_3),
        (4, 11569, CAP_NETWORK_ERA_4),
    ];

    let (_, chain_id, era_bit) = ERAS
        .iter()
        .copied()
        .find(|(era, _, _)| *era == NETWORK_ERA)
        .unwrap_or_else(|| {
            panic!(
                "NETWORK_ERA {} has no row: add (era, chain ID, capability bit)",
                NETWORK_ERA
            )
        });
    assert_eq!(
        DEFAULT_CHAIN_ID, chain_id,
        "DEFAULT_CHAIN_ID does not match era {}",
        NETWORK_ERA
    );
    assert_eq!(
        era_bit.count_ones(),
        1,
        "era {} needs its own capability bit",
        NETWORK_ERA
    );
    assert_ne!(
        REQUIRED_CAPABILITIES & era_bit,
        0,
        "era {}'s bit must be required of peers",
        NETWORK_ERA
    );

    for (era, old_chain_id, old_bit) in ERAS.iter().copied().filter(|(e, _, _)| *e < NETWORK_ERA) {
        assert_ne!(
            chain_id, old_chain_id,
            "era {} reuses era {}'s chain ID, so its transactions would replay",
            NETWORK_ERA, era
        );
        assert_eq!(
            REQUIRED_CAPABILITIES & old_bit,
            0,
            "era {}'s bit is still required",
            era
        );
        assert_ne!(
            old_bit, era_bit,
            "era {} reuses era {}'s capability bit",
            NETWORK_ERA, era
        );
    }
}

/// A peer frame that claims a huge length for a list, a byte string or a text
/// field is refused as too short. Nothing is reserved for the claimed length:
/// a reservation that size would abort this test.
#[test]
fn a_frame_claiming_a_huge_length_is_refused_without_a_huge_allocation() {
    let hashes = NetworkMessage::RequestMissingParents {
        hashes: vec![Hash([0xAB; 32])],
    };
    let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, 0);
    tx.data = vec![0xCD; 24];
    let header = crate::blockchain::BlockHeader::new(
        vec![],
        0,
        crate::types::StreamType::StreamA,
        4,
        1_000_000_000,
    );
    let block = NetworkMessage::NewBlock {
        block: Block::new(header, vec![tx]),
    };
    let marker = "listen-address-marker";
    let handshake = NetworkMessage::Handshake {
        listen_addr: marker.to_string(),
        capabilities: 0,
    };

    // Each case: the message, bytes that follow the length field, and that length.
    let cases = [
        (hashes, vec![0xAB; 32], 1u64),
        (block, vec![0xCD; 24], 24),
        (handshake, marker.as_bytes().to_vec(), marker.len() as u64),
    ];
    for (message, follows, length) in cases {
        let frame = bincode::serialize(&timestamped(message)).expect("serialize");
        let at = frame
            .windows(follows.len())
            .position(|w| w == follows.as_slice())
            .expect("marker in frame")
            - 8;
        assert_eq!(frame[at..at + 8], length.to_le_bytes());

        for claimed in [1u64 << 32, 1 << 40, u64::MAX] {
            let mut patched = frame.clone();
            patched[at..at + 8].copy_from_slice(&claimed.to_le_bytes());
            assert!(bincode::deserialize::<TimestampedMessage>(&patched).is_err());
            assert!(bincode::deserialize::<TimestampedMessage>(&patched[..at + 8]).is_err());
        }
    }
}

/// Peers to relay to can be chosen whatever their latencies: ones a few
/// milliseconds apart must still sort in a consistent order, or the sort may panic.
#[tokio::test]
async fn relay_peers_are_chosen_for_any_mix_of_latencies() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let network = NetworkManager::new(
        Arc::new(RwLock::new(Blockchain::new())),
        "127.0.0.1:0".parse().unwrap(),
    );
    let peers: Vec<SocketAddr> = (1..=50)
        .map(|n| SocketAddr::from(([10, 0, 0, n], 8080)))
        .collect();
    network.peers.write().await.extend(peers.iter().copied());

    let mut rng = StdRng::seed_from_u64(7);
    for _ in 0..200 {
        {
            let mut scores = network.peer_scores.write().await;
            for peer in &peers {
                let score = scores.entry(*peer).or_insert_with(PeerScore::default);
                score.latency_ms = rng.gen_bool(0.9).then(|| rng.gen_range(0..100));
                score.bytes_received = rng.gen_range(0..1_000);
            }
        }
        *network.cached_fanout_peers.write().await = None;
        let chosen = network.select_peers_for_fanout(7).await;
        let distinct: HashSet<SocketAddr> = chosen.iter().copied().collect();
        assert_eq!((chosen.len(), distinct.len()), (7, 7));
    }

    // Two peers in the same 10 ms step: the one that sends more new data first.
    {
        let mut scores = network.peer_scores.write().await;
        for (n, peer) in peers.iter().enumerate() {
            let score = scores.entry(*peer).or_insert_with(PeerScore::default);
            (score.latency_ms, score.bytes_received) = match n {
                0 => (Some(31), 10),
                1 => (Some(38), 1_000),
                _ => (Some(500), 10),
            };
        }
    }
    *network.cached_fanout_peers.write().await = None;
    let chosen = network.select_peers_for_fanout(7).await;
    assert_eq!(chosen[..2], [peers[1], peers[0]]);
}
