//! Stress a node's QUIC transport with peers that never get read (roadmap 3.2).
//!
//! Run the victim and the attack as separate processes, so the victim's memory and
//! CPU can be measured on its own:
//!
//! ```text
//! cargo run --release --example p2p_stress -- victim 127.0.0.1:47000
//! cargo run --release --example p2p_stress -- attack 127.0.0.1:47000 50
//! ```
//!
//! The victim builds its endpoint with the node's own `create_endpoint` and accepts
//! connections through `spawn_acceptor`, so it uses the node's transport limits and
//! authentication. It then never reads anything: the worst case for buffering.
//! Each attacking connection authenticates with its own ML-DSA identity, then opens
//! as many bidirectional and unidirectional streams as the victim allows, writes to
//! each until flow control stops it, and sends 1 KiB datagrams. It prints what the
//! victim accepted: streams, and bytes it must now hold unread.

use irondag::pqc::PqAccount;
use irondag::quic_transport::{
    connect_to_peer, create_endpoint, init_crypto_provider, spawn_acceptor,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Most streams of each kind an attacker tries to open per connection.
const STREAM_TRIES: usize = 200;
/// How long a stream open or a write may wait before the attacker counts it as refused.
const BLOCKED_AFTER: Duration = Duration::from_millis(300);
/// How long each connection keeps writing.
const WRITE_FOR: Duration = Duration::from_secs(5);
/// Datagrams sent per connection.
const DATAGRAMS: usize = 2_000;

#[tokio::main]
async fn main() {
    init_crypto_provider();
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: p2p_stress victim <addr> | p2p_stress attack <addr> <connections>";
    let addr: SocketAddr = args.get(2).expect(usage).parse().expect("address");
    match args.get(1).map(String::as_str) {
        Some("victim") => victim(addr).await,
        Some("attack") => {
            let connections: usize = args.get(3).expect(usage).parse().expect("connections");
            attack(addr, connections).await
        }
        _ => panic!("{}", usage),
    }
}

async fn victim(addr: SocketAddr) {
    let endpoint = create_endpoint(addr, 30).expect("endpoint");
    let identity = Arc::new(PqAccount::new_dilithium3());
    let mut accepted = spawn_acceptor(endpoint.clone(), identity);
    println!(
        "victim listening on {} (pid {})",
        endpoint.local_addr().unwrap(),
        std::process::id()
    );
    let mut held = Vec::new();
    while let Some((connection, _peer)) = accepted.recv().await {
        // Held and never read.
        held.push(connection);
        println!("victim holds {} connections", held.len());
    }
}

async fn attack(addr: SocketAddr, connections: usize) {
    let started = Instant::now();
    let tasks: Vec<_> = (0..connections)
        .map(|_| tokio::spawn(attack_one(addr)))
        .collect();
    let (mut bidi, mut uni, mut bytes, mut datagram_bytes, mut failed) = (0, 0, 0u64, 0u64, 0);
    for task in tasks {
        match task.await.expect("attack task") {
            Some(result) => {
                bidi += result.bidi;
                uni += result.uni;
                bytes += result.bytes;
                datagram_bytes += result.datagram_bytes;
            }
            None => failed += 1,
        }
    }
    let ok = connections - failed;
    println!(
        "{} connections ({} failed) in {:.1}s",
        ok,
        failed,
        started.elapsed().as_secs_f64()
    );
    if let (Some(bidi), Some(uni)) = (bidi.checked_div(ok), uni.checked_div(ok)) {
        println!(
            "per connection: {} bidi streams, {} uni streams, {:.2} MiB of stream data accepted unread, {:.2} MiB of datagrams sent",
            bidi,
            uni,
            bytes as f64 / ok as f64 / 1048576.0,
            datagram_bytes as f64 / ok as f64 / 1048576.0
        );
        println!(
            "total stream data the victim must hold: {:.1} MiB",
            bytes as f64 / 1048576.0
        );
    }
    // Keep the connections open while the victim is measured.
    tokio::time::sleep(Duration::from_secs(10)).await;
}

struct Attack {
    bidi: usize,
    uni: usize,
    bytes: u64,
    datagram_bytes: u64,
}

async fn attack_one(addr: SocketAddr) -> Option<Attack> {
    let endpoint = create_endpoint("127.0.0.1:0".parse().unwrap(), 30).ok()?;
    let identity = PqAccount::new_dilithium3();
    let (connection, _) = connect_to_peer(&endpoint, addr, &identity).await.ok()?;
    let written = Arc::new(AtomicU64::new(0));
    let mut writers = Vec::new();

    let mut bidi = 0;
    for _ in 0..STREAM_TRIES {
        let Ok(Ok((send, recv))) = tokio::time::timeout(BLOCKED_AFTER, connection.open_bi()).await
        else {
            break;
        };
        bidi += 1;
        writers.push(tokio::spawn(write_until_blocked(
            send,
            written.clone(),
            Some(recv),
        )));
    }
    let mut uni = 0;
    for _ in 0..STREAM_TRIES {
        let Ok(Ok(send)) = tokio::time::timeout(BLOCKED_AFTER, connection.open_uni()).await else {
            break;
        };
        uni += 1;
        writers.push(tokio::spawn(write_until_blocked(
            send,
            written.clone(),
            None,
        )));
    }
    let mut datagram_bytes = 0u64;
    for _ in 0..DATAGRAMS {
        if connection.send_datagram(vec![0u8; 1024].into()).is_ok() {
            datagram_bytes += 1024;
        }
    }
    for writer in writers {
        let _ = writer.await;
    }
    // The endpoint and connection stay alive until the caller's sleep ends.
    std::mem::forget(endpoint);
    std::mem::forget(connection);
    Some(Attack {
        bidi,
        uni,
        bytes: written.load(Ordering::Relaxed),
        datagram_bytes,
    })
}

/// Write 64 KiB chunks until flow control holds a write for `BLOCKED_AFTER`, or
/// `WRITE_FOR` passes.
async fn write_until_blocked(
    mut send: quinn::SendStream,
    written: Arc<AtomicU64>,
    _keep: Option<quinn::RecvStream>,
) {
    let chunk = vec![7u8; 64 * 1024];
    let deadline = Instant::now() + WRITE_FOR;
    while Instant::now() < deadline {
        match tokio::time::timeout(BLOCKED_AFTER, send.write(&chunk)).await {
            Ok(Ok(n)) => {
                written.fetch_add(n as u64, Ordering::Relaxed);
            }
            _ => break,
        }
    }
    std::mem::forget(send);
}
