//! Cost of two per-block consensus paths (roadmap brief 5).
//!
//! 1. BLOCKHASH: 1.5 million calls, about what a block's gas allows at 20 gas per
//!    call, against a full 256-entry window. Measured with the binary search
//!    `BlockEnv::block_hash` uses and with the linear scan it replaced.
//! 2. `KCluster::classify` on a wide DAG: a 300-block selected chain and a
//!    100-block side chain that forks 200 heights below its tip. The block that
//!    merges both has a merge set of 100 whose checks reach 200 heights back.

use criterion::black_box;
use criterion::criterion_group;
use criterion::criterion_main;
use criterion::Criterion;
use irondag::consensus::kcluster::{KCluster, KCLUSTER_DEPTH, KCLUSTER_K};
use irondag::consensus::order::DagNode;
use irondag::evm::{BlockEnv, BLOCKHASH_WINDOW};
use irondag::types::{Hash, StreamType};
use std::sync::Arc;
use std::time::Duration;

const CALLS: u64 = 1_500_000;

fn blockhash(c: &mut Criterion) {
    let number = 10_000u64;
    let hashes: Vec<(u64, [u8; 32])> = (number - BLOCKHASH_WINDOW..number)
        .rev()
        .map(|n| (n, [n as u8; 32]))
        .collect();
    let env = BlockEnv {
        block_hashes: Arc::new(hashes),
        ..BlockEnv::at(number, 0)
    };
    // The lookup before brief 5, for comparison.
    let scan = |n: u64| -> [u8; 32] {
        if n >= env.number || env.number - n > BLOCKHASH_WINDOW {
            return [0u8; 32];
        }
        env.block_hashes
            .iter()
            .find(|(m, _)| *m == n)
            .map_or([0u8; 32], |(_, h)| *h)
    };
    let mut group = c.benchmark_group("blockhash_1_5m_calls");
    group.sample_size(10);
    group.bench_function("binary_search", |b| {
        b.iter(|| {
            let mut acc = 0u8;
            for i in 0..CALLS {
                acc ^= env.block_hash(black_box(number - 1 - i % BLOCKHASH_WINDOW))[0];
            }
            acc
        })
    });
    group.bench_function("linear_scan", |b| {
        b.iter(|| {
            let mut acc = 0u8;
            for i in 0..CALLS {
                acc ^= scan(black_box(number - 1 - i % BLOCKHASH_WINDOW))[0];
            }
            acc
        })
    });
    group.finish();
}

fn hash_of(i: u64) -> Hash {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_be_bytes());
    Hash(h)
}

fn node(parents: Vec<Hash>, timestamp: u64) -> DagNode {
    DagNode {
        parents,
        stream: StreamType::StreamA,
        difficulty: 1,
        timestamp,
        hash_version: 1,
    }
}

fn classify(c: &mut Criterion) {
    const CHAIN: u64 = 300;
    const SIDE: u64 = 100;
    const FORK_DEPTH: u64 = 200;
    let mut dag = KCluster::new(KCLUSTER_K, KCLUSTER_DEPTH);
    dag.insert(hash_of(0), node(vec![], 0));
    for i in 1..CHAIN {
        dag.insert(hash_of(i), node(vec![hash_of(i - 1)], i));
    }
    let mut side_tip = hash_of(CHAIN - 1 - FORK_DEPTH);
    for j in 0..SIDE {
        let h = hash_of(1_000_000 + j);
        dag.insert(h, node(vec![side_tip], CHAIN - FORK_DEPTH + j));
        side_tip = h;
    }
    let merging = node(vec![hash_of(CHAIN - 1), side_tip], CHAIN);
    let (_, taken) = dag.classify(&merging);
    assert_eq!(taken.len(), SIDE as usize, "merge set");

    let mut group = c.benchmark_group("kcluster_classify");
    group.bench_function("merge_set_100_depth_200", |b| {
        b.iter(|| dag.classify(black_box(&merging)))
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(5));
    targets = blockhash, classify
}
criterion_main!(benches);
