//! Measure the cost of one Stream A (Blake3) hash against one Stream B (Argon2d) hash
//! on this machine, single-threaded, through the miner's own loop (`pow::mine_block`).
//! The difficulty is u64::MAX so no hash succeeds and every iteration is a full hash.
//!
//! Run with: cargo run --release --example pow_ratio

use irondag::blockchain::BlockHeader;
use irondag::types::{Hash, StreamType};
use std::time::{Duration, Instant};

/// Hashes per second for `stream`, sized to run for about `secs` seconds.
fn rate(stream: StreamType, secs: f64) -> f64 {
    let parents = vec![Hash([7u8; 32]), Hash([9u8; 32])];
    let header = BlockHeader::new(parents, 1234, stream, u64::MAX, 1_000_000_000);
    let root = irondag::pow::calculate_transactions_root(&[]);
    let mut n = 16u64;
    loop {
        let start = Instant::now();
        let found = irondag::pow::mine_block(&header, &root, stream, Some(n));
        let took = start.elapsed();
        assert!(found.is_none(), "difficulty u64::MAX should never be met");
        if took >= Duration::from_secs_f64(secs) {
            return n as f64 / took.as_secs_f64();
        }
        // Grow towards the target duration.
        let scale = (secs / took.as_secs_f64().max(1e-6)).clamp(2.0, 100.0);
        n = (n as f64 * scale) as u64;
    }
}

fn main() {
    println!(
        "stream_b memory per hash: {} KiB",
        irondag::pow::STREAM_B_MEMORY_KIB
    );
    for round in 1..=3 {
        let a = rate(StreamType::StreamA, 5.0);
        let b = rate(StreamType::StreamB, 10.0);
        println!(
            "round {round}: stream_a {a:.0} H/s, stream_b {b:.1} H/s ({:.2} ms/hash), ratio {:.0}",
            1000.0 / b,
            a / b
        );
    }
}
