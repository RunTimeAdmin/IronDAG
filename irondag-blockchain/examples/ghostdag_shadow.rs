//! Fork 3 shadow mode: replay a node's stored DAG through the GHOSTDAG k-cluster rule
//! (`consensus::kcluster`) and report the k that honest blocks need, how far back
//! the check has to read (the depth a "red by depth" bound must allow), and how
//! many blocks each k would turn red. Consensus is not touched: this only reads
//! blocks.
//!
//! Run it on a stopped node's data directory or a copy of one. Opening takes the
//! directory's lock and may upgrade its storage format.
//!
//!   cargo run --release --example ghostdag_shadow -- <data_dir> [k ...]

use irondag::consensus::kcluster::{Candidate, KCluster, UNBOUNDED, UNBOUNDED_DEPTH};
use irondag::consensus::order::DagNode;
use irondag::storage::{BlockStore, Database};
use irondag::types::{Hash, StreamType};
use std::collections::{BTreeMap, HashMap, HashSet};

fn letter(stream: StreamType) -> char {
    match stream {
        StreamType::StreamA => 'A',
        StreamType::StreamB => 'B',
        StreamType::StreamC => 'C',
    }
}

fn short(hash: &Hash) -> String {
    hash.0[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// The value at quantile `q` of sorted `v` (nearest rank).
fn quantile(v: &[usize], q: f64) -> usize {
    let rank = ((q * v.len() as f64).ceil() as usize).clamp(1, v.len());
    v[rank - 1]
}

fn classify(nodes: &[(Hash, DagNode)], k: usize) -> (KCluster, HashMap<Hash, Vec<Candidate>>) {
    let mut dag = KCluster::new(k, UNBOUNDED_DEPTH);
    let mut taken = HashMap::new();
    for (hash, node) in nodes {
        let candidates = dag.insert(*hash, node.clone());
        if !candidates.is_empty() {
            taken.insert(*hash, candidates);
        }
    }
    (dag, taken)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: ghostdag_shadow <data_dir> [k ...]");
        std::process::exit(2);
    };
    let mut ks: Vec<usize> = args
        .map(|a| a.parse().expect("k must be a number"))
        .collect();
    if ks.is_empty() {
        ks = vec![2, 4, 6, 8, 10, 12, 16, 24, 32];
    }

    let db = Database::open(&dir).expect("open the data directory (is the node stopped?)");
    let mut blocks = BlockStore::new(&db)
        .get_all_blocks()
        .expect("read stored blocks");
    // A block's number is its highest parent's plus one, so this puts parents first.
    blocks.sort_by_key(|b| (b.header.block_number, b.hash));
    let nodes: Vec<(Hash, DagNode)> = blocks.iter().map(DagNode::of).collect();
    let stream: HashMap<Hash, char> = blocks
        .iter()
        .map(|b| (b.hash, letter(b.header.stream_type)))
        .collect();
    let time: HashMap<Hash, u64> = blocks
        .iter()
        .map(|b| (b.hash, b.header.timestamp))
        .collect();
    let known: HashSet<Hash> = stream.keys().copied().collect();
    let orphans = blocks
        .iter()
        .filter(|b| !b.header.parent_hashes.is_empty())
        .filter(|b| b.header.parent_hashes.iter().any(|p| !known.contains(p)))
        .count();
    let count = |s: char| stream.values().filter(|c| **c == s).count();
    // Genesis has a fixed timestamp, so leave it out of the time span.
    let times = || {
        blocks
            .iter()
            .filter(|b| b.header.block_number > 0)
            .map(|b| b.header.timestamp)
    };
    let (first, last) = (times().min().unwrap_or(0), times().max().unwrap_or(0));
    println!("data dir: {dir}");
    println!(
        "blocks: {} (A {}, B {}, C {}), {} with a parent not stored, {:.1} h of timestamps",
        blocks.len(),
        count('A'),
        count('B'),
        count('C'),
        orphans,
        (last.saturating_sub(first)) as f64 / 3_600.0
    );

    // k unbounded: every block is blue; record what each merged block needed.
    let (dag, taken) = classify(&nodes, UNBOUNDED);
    let Some(tip) = dag.best_tip() else {
        println!("no blocks");
        return;
    };
    let chain = dag.selected_chain(&tip);
    let merged: Vec<&Candidate> = chain
        .iter()
        .filter_map(|c| taken.get(c))
        .flatten()
        .collect();
    let past = chain.len() + merged.len();
    println!(
        "best tip {} at height {}: selected chain {} blocks, {} merged, {} blocks not in its past",
        short(&tip),
        dag.data(&tip).map_or(0, |d| d.height),
        chain.len(),
        merged.len(),
        blocks.len().saturating_sub(past)
    );

    let mut needs: Vec<usize> = merged.iter().map(|c| c.needs_k).collect();
    needs.sort_unstable();
    if needs.is_empty() {
        println!("no merged blocks: every block is on one chain, any k keeps them blue");
    } else {
        println!(
            "k needed by merged blocks (unbounded run): p50 {}  p90 {}  p99 {}  p99.9 {}  max {}",
            quantile(&needs, 0.5),
            quantile(&needs, 0.9),
            quantile(&needs, 0.99),
            quantile(&needs, 0.999),
            needs[needs.len() - 1]
        );
        let mut histogram: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for c in &merged {
            let entry = histogram.entry(c.needs_k).or_default();
            if stream[&c.hash] == 'A' {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        println!("  k needed: merged blocks (Stream A / B)");
        for (k, (a, b)) in &histogram {
            println!("  {k:>8}: {:>7} ({a} / {b})", a + b);
        }

        // Heights below the selected parent each check read. Fork 3 marks a block
        // red if its check would read deeper than a fixed bound, so that bound must
        // sit well above the honest maximum.
        let mut depths: Vec<usize> = merged.iter().map(|c| c.depth as usize).collect();
        depths.sort_unstable();
        let deepest = |s: char| {
            merged
                .iter()
                .filter(|c| stream[&c.hash] == s)
                .map(|c| c.depth)
                .max()
                .unwrap_or(0)
        };
        println!(
            "check depth (heights below the selected parent): p50 {}  p90 {}  p99 {}  p99.9 {}  max {} (A {}, B {})",
            quantile(&depths, 0.5),
            quantile(&depths, 0.9),
            quantile(&depths, 0.99),
            quantile(&depths, 0.999),
            depths[depths.len() - 1],
            deepest('A'),
            deepest('B')
        );
        let mut depth_histogram: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
        for c in &merged {
            let entry = depth_histogram.entry(c.depth).or_default();
            if stream[&c.hash] == 'A' {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        println!("  check depth: merged blocks (Stream A / B)");
        for (d, (a, b)) in &depth_histogram {
            println!("  {d:>8}: {:>7} ({a} / {b})", a + b);
        }

        // When the tail was mined: bursts point at a partition or restart, not at
        // steady-state latency, and should not set k on their own.
        let p99 = quantile(&needs, 0.99);
        let mut bursts: BTreeMap<u64, (usize, usize, u64)> = BTreeMap::new();
        for c in merged.iter().filter(|c| c.needs_k > p99) {
            let entry = bursts.entry(time[&c.hash] / 600 * 600).or_default();
            entry.0 += 1;
            entry.1 = entry.1.max(c.needs_k);
            entry.2 = entry.2.max(c.depth);
        }
        println!("  merged blocks needing k above p99 ({p99}), by 10 minutes (UTC): blocks, max k, max depth");
        for (start, (n, k, depth)) in &bursts {
            let at = time::OffsetDateTime::from_unix_timestamp(*start as i64).map_or_else(
                |_| start.to_string(),
                |d| {
                    format!(
                        "{:04}-{:02}-{:02} {:02}:{:02}",
                        d.year(),
                        u8::from(d.month()),
                        d.day(),
                        d.hour(),
                        d.minute()
                    )
                },
            );
            println!("  {at}: {n:>5}  k {k:>3}  depth {depth:>3}");
        }
    }

    // Each k: red blocks in the best tip's past.
    println!("  k | best tip     | red in its past (A / B) | share of its past");
    for k in ks {
        let (dag, _) = classify(&nodes, k);
        let Some(tip) = dag.best_tip() else { continue };
        let reds = dag.reds(&tip);
        let red_a = reds.iter().filter(|h| stream[*h] == 'A').count();
        let chain = dag.selected_chain(&tip);
        let past: usize = chain.len()
            + chain
                .iter()
                .filter_map(|c| dag.data(c))
                .map(|d| d.mergeset_blues.len().saturating_sub(1) + d.mergeset_reds.len())
                .sum::<usize>();
        println!(
            "{k:>3} | {} | {:>7} ({red_a} / {}) | {:.3}%",
            short(&tip),
            reds.len(),
            reds.len() - red_a,
            100.0 * reds.len() as f64 / past.max(1) as f64
        );
    }
}
