//! Heap held per block by the k-cluster (`KCluster`) and the applied order
//! (`AppliedOrder`), broken down by field, on a simulated DAG of two miners. A
//! "race" is two blocks on the same tips, which the next block merges. Builds no
//! node and opens no database.
//!
//!   cargo run --release --example kcluster_memory -- [blocks] [race_percent ...]

use irondag::consensus::kcluster::{KCluster, KCLUSTER_DEPTH, KCLUSTER_K};
use irondag::consensus::order::{AppliedOrder, DagNode};
use irondag::types::{Hash, StreamType};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// The system allocator, counting the bytes live on the heap.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            LIVE.fetch_add(new_size, Relaxed);
            LIVE.fetch_sub(layout.size(), Relaxed);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live() -> usize {
    LIVE.load(Relaxed)
}

/// Heap bytes a clone of `value` takes.
fn heap_of<T: Clone>(value: &T) -> usize {
    let before = live();
    let copy = value.clone();
    let bytes = live() - before;
    drop(copy);
    bytes
}

fn hash_of(n: u64) -> Hash {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    bytes[8..16].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    Hash(bytes)
}

/// `blocks` blocks from a genesis. With chance `race` a step mines two blocks on
/// the same tips instead of one.
fn simulate(blocks: u64, race: f64, seed: u64) -> Vec<(Hash, DagNode)> {
    let mut state = seed;
    let mut next_random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) as f64 / (1u64 << 53) as f64
    };
    let mut nodes = Vec::new();
    let mut tips = Vec::new();
    let mut n = 0u64;
    while n < blocks {
        let width = if !tips.is_empty() && next_random() < race {
            2
        } else {
            1
        };
        let mut new_tips = Vec::new();
        for _ in 0..width.min(blocks - n) {
            let stream = if next_random() < 0.5 {
                StreamType::StreamA
            } else {
                StreamType::StreamB
            };
            let hash = hash_of(n);
            let node = DagNode {
                parents: tips.clone(),
                stream,
                difficulty: 1_000_000,
                timestamp: 1_765_000_000 + n * 4,
                hash_version: 1,
            };
            nodes.push((hash, node));
            new_tips.push(hash);
            n += 1;
        }
        tips = new_tips;
    }
    nodes
}

fn per_block(bytes: usize, blocks: u64) -> f64 {
    bytes as f64 / blocks as f64
}

fn main() {
    let mut args = std::env::args().skip(1);
    let blocks: u64 = args
        .next()
        .map(|a| a.parse().expect("blocks must be a number"))
        .unwrap_or(150_000);
    let mut races: Vec<f64> = args
        .map(|a| a.parse::<f64>().expect("race must be a percent") / 100.0)
        .collect();
    if races.is_empty() {
        races = vec![0.1, 0.3];
    }

    for race in races {
        let nodes = simulate(blocks, race, 0x1d4a_6c3e_55aa_0f17);
        let hashes: Vec<Hash> = nodes.iter().map(|(h, _)| *h).collect();

        let before = live();
        let mut cluster = KCluster::new(KCLUSTER_K, KCLUSTER_DEPTH);
        let mut reds = 0usize;
        for (hash, node) in nodes {
            reds += cluster
                .insert(hash, node)
                .iter()
                .filter(|c| !c.blue)
                .count();
        }
        let cluster_bytes = live() - before;

        let (mut parents, mut blues, mut red_vecs, mut sizes, mut size_entries) = (0, 0, 0, 0, 0);
        for hash in &hashes {
            parents += heap_of(&cluster.node(hash).expect("added").parents);
            let data = cluster.data(hash).expect("added");
            blues += heap_of(&data.mergeset_blues);
            red_vecs += heap_of(&data.mergeset_reds);
            sizes += heap_of(&data.blues_anticone_sizes);
            size_entries += data.blues_anticone_sizes.len();
        }
        let fields = parents + blues + red_vecs + sizes;

        let before = live();
        let applied = AppliedOrder::new(hashes.iter().copied());
        let applied_bytes = live() - before;

        println!(
            "{blocks} blocks, {:.0}% races, {reds} red, k = {KCLUSTER_K}",
            race * 100.0
        );
        println!(
            "  KCluster          {:>8.1} MiB  {:>6.0} B/block",
            cluster_bytes as f64 / 1048576.0,
            per_block(cluster_bytes, blocks)
        );
        println!(
            "    maps and sets   {:>6.0} B/block (nodes, data, child_count, tips)",
            per_block(cluster_bytes.saturating_sub(fields), blocks)
        );
        println!(
            "      inline: BlueData {} B, DagNode {} B, Hash {} B",
            std::mem::size_of::<irondag::consensus::kcluster::BlueData>(),
            std::mem::size_of::<DagNode>(),
            std::mem::size_of::<Hash>()
        );
        println!(
            "    parents         {:>6.0} B/block",
            per_block(parents, blocks)
        );
        println!(
            "    mergeset_blues  {:>6.0} B/block",
            per_block(blues, blocks)
        );
        println!(
            "    mergeset_reds   {:>6.0} B/block",
            per_block(red_vecs, blocks)
        );
        println!(
            "    anticone sizes  {:>6.0} B/block ({:.1} entries a block)",
            per_block(sizes, blocks),
            size_entries as f64 / blocks as f64
        );
        println!(
            "  AppliedOrder      {:>8.1} MiB  {:>6.0} B/block",
            applied_bytes as f64 / 1048576.0,
            per_block(applied_bytes, blocks)
        );
        drop(applied);
        drop(cluster);
    }
}
