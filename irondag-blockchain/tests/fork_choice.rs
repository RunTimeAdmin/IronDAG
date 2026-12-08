//! D8 fork choice: tips and ordering rank by cumulative proof-of-work, not block count.

use irondag::blockchain::{Block, BlockHeader};
use irondag::consensus::GhostDAG;
use irondag::types::{Hash, StreamType};

const BASE_FEE: u128 = 1_000_000_000;
const T0: u64 = 1_800_000_000;

fn block(parents: Vec<Hash>, number: u64, difficulty: u64, timestamp: u64) -> Block {
    let mut header = BlockHeader::new(parents, number, StreamType::StreamA, difficulty, BASE_FEE);
    header.timestamp = timestamp;
    Block::new(header, vec![])
}

/// Genesis, one heavy block on it, and a longer branch of five light blocks.
fn heavy_vs_long() -> (Block, Block, Vec<Block>) {
    let genesis = block(vec![], 0, 1, T0);
    let heavy = block(vec![genesis.hash], 1, 1_000, T0 + 10);
    let mut light = Vec::new();
    let mut parent = genesis.hash;
    for n in 1..=5 {
        let b = block(vec![parent], n, 10, T0 + 2 * n);
        parent = b.hash;
        light.push(b);
    }
    (genesis, heavy, light)
}

fn ordered_hashes(dag: &GhostDAG) -> Vec<Hash> {
    dag.get_ordered_blocks()
        .unwrap()
        .into_iter()
        .map(|b| b.hash)
        .collect()
}

#[test]
fn heavier_branch_beats_longer_branch() {
    let (genesis, heavy, light) = heavy_vs_long();
    let mut dag = GhostDAG::new();
    dag.add_block(&genesis).unwrap();
    for b in &light {
        dag.add_block(b).unwrap();
    }
    dag.add_block(&heavy).unwrap();

    let light_tip = light.last().unwrap();
    // The light branch is longer...
    assert!(dag.get_blue_score(&light_tip.hash) > dag.get_blue_score(&heavy.hash));
    // ...but carries less work, so fork choice prefers the heavy block.
    assert_eq!(dag.get_blue_work(&heavy.hash), Some(1 + 1_000));
    assert_eq!(dag.get_blue_work(&light_tip.hash), Some(1 + 5 * 10));
    assert_eq!(dag.get_tips()[0], heavy.hash);
    assert_eq!(ordered_hashes(&dag)[0], heavy.hash);
}

#[test]
fn fork_choice_does_not_depend_on_arrival_order() {
    let (genesis, heavy, light) = heavy_vs_long();

    let mut heavy_first = GhostDAG::new();
    heavy_first.add_block(&genesis).unwrap();
    heavy_first.add_block(&heavy).unwrap();
    for b in &light {
        heavy_first.add_block(b).unwrap();
    }

    let mut light_first = GhostDAG::new();
    light_first.add_block(&genesis).unwrap();
    for b in &light {
        light_first.add_block(b).unwrap();
    }
    light_first.add_block(&heavy).unwrap();

    assert_eq!(heavy_first.get_tips(), light_first.get_tips());
    assert_eq!(ordered_hashes(&heavy_first), ordered_hashes(&light_first));
}

#[test]
fn equal_work_ties_break_the_same_way_everywhere() {
    let genesis = block(vec![], 0, 1, T0);
    // Same work, score and timestamp; only the nonce (and so the hash) differs.
    let a = block(vec![genesis.hash], 1, 50, T0 + 5);
    let mut b_header = a.header.clone();
    b_header.nonce = 1;
    let b = Block::new(b_header, vec![]);
    assert_ne!(a.hash, b.hash);
    let lower = a.hash.min(b.hash);

    for order in [[&a, &b], [&b, &a]] {
        let mut dag = GhostDAG::new();
        dag.add_block(&genesis).unwrap();
        for blk in order {
            dag.add_block(blk).unwrap();
        }
        assert_eq!(dag.get_tips()[0], lower);
        assert_eq!(ordered_hashes(&dag)[0], lower);
    }
}

#[test]
fn merging_block_counts_its_whole_past() {
    let (genesis, heavy, light) = heavy_vs_long();
    let mut dag = GhostDAG::new();
    dag.add_block(&genesis).unwrap();
    dag.add_block(&heavy).unwrap();
    for b in &light {
        dag.add_block(b).unwrap();
    }
    // A block referencing both branches counts both (Fork 1): the heavy block it
    // selects as parent, the five light blocks it merges, and itself.
    let merge = block(vec![light.last().unwrap().hash, heavy.hash], 6, 10, T0 + 20);
    dag.add_block(&merge).unwrap();
    assert_eq!(
        dag.get_blue_work(&merge.hash),
        Some(1 + 1_000 + 5 * 10 + 10)
    );
    assert_eq!(dag.get_tips()[0], merge.hash);
}

/// Fork 1: Stream B difficulty counts 1,000,000 times. A Stream A block that does not
/// name the newer Stream B blocks ranks below them, though its raw difficulty is
/// higher than theirs together.
#[test]
fn stale_stream_a_block_ranks_below_newer_stream_b_blocks() {
    let genesis = block(vec![], 0, 1, T0);
    let mut dag = GhostDAG::new();
    dag.add_block(&genesis).unwrap();
    let mut tip = genesis.hash;
    for n in 1..=5 {
        let mut header = BlockHeader::new(vec![tip], n, StreamType::StreamB, 32, BASE_FEE);
        header.timestamp = T0 + 5 * n;
        let b = Block::new(header, vec![]);
        dag.add_block(&b).unwrap();
        tip = b.hash;
    }
    let stale = block(vec![genesis.hash], 1, 512, T0 + 30);
    dag.add_block(&stale).unwrap();

    assert_eq!(dag.get_blue_work(&stale.hash), Some(1 + 512));
    assert_eq!(dag.get_blue_work(&tip), Some(1 + 5 * 32 * 1_000_000));
    assert_eq!(dag.get_tips(), vec![tip, stale.hash]);
}
