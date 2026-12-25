//! Ports for tests that start a node. Included with `#[path]`, so that a test file
//! needs nothing else from `common`.

use std::sync::atomic::{AtomicU16, Ordering};

/// A port that is free now and that no other test in this file gets. A fixed port fails
/// where something else has it, or where Windows has reserved it. These are below the UDP
/// ports systems pick for outgoing traffic, so nothing takes a P2P port while a test
/// restarts a node on it. A node's gRPC port is its RPC port plus 1,000.
pub fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::SeqCst);
        assert!(port < 21_000, "no free port from 20000 to 20999");
        let udp = std::net::UdpSocket::bind(("0.0.0.0", port));
        let tcp = std::net::TcpListener::bind(("127.0.0.1", port));
        if udp.is_ok() && tcp.is_ok() {
            return port;
        }
    }
}
