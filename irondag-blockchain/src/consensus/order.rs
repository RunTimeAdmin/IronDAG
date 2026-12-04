//! Canonical execution order of the DAG (design item D3b-2).
//!
//! Every node holding the same blocks computes the same order, whatever order the
//! blocks arrived in. The construction follows Kaspa's:
//!
//! - A block's work is its heaviest parent's work plus its own difficulty, and its
//!   score is the highest parent score plus one, as in `GhostDAG` (D8).
//! - Its selected parent is the parent ranked first by fork choice: most work, then
//!   highest score, then oldest timestamp, then lowest hash.
//! - The order of a block is the order of its selected parent, then its merge set
//!   (the blocks in its past that are not in its selected parent's past) sorted by
//!   work and then hash, then the block itself. A child always has more work than
//!   each of its parents, so that sort puts parents first.
//! - The order of the DAG is the order of its best tip, the tip ranked first by the
//!   same fork choice.
//!
//! Extending the best tip only appends to the order. A side block that arrives late
//! joins the merge set of a later block; it never reorders what came before.
//! Parents outside the given blocks (pruned, or not yet received) are ignored, as
//! `GhostDAG` ignores parents outside its retained window.
//!
//! Nothing executes in this order yet; D3b-3 does.

use crate::blockchain::Block;
use crate::types::Hash;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};

/// The parts of a block header the order depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNode {
    pub parents: Vec<Hash>,
    pub difficulty: u64,
    pub timestamp: u64,
}

impl DagNode {
    /// The node for a block, with its hash.
    pub fn of(block: &Block) -> (Hash, DagNode) {
        (
            block.hash,
            DagNode {
                parents: block.header.parent_hashes.clone(),
                difficulty: block.header.difficulty,
                timestamp: block.header.timestamp,
            },
        )
    }
}

/// Fork-choice rank: a greater key is preferred.
type ForkChoiceKey = (u128, u64, Reverse<u64>, Reverse<Hash>);

/// A set of blocks with their cumulative work and score.
#[derive(Debug, Clone, Default)]
pub struct CanonicalDag {
    nodes: HashMap<Hash, DagNode>,
    work: HashMap<Hash, u128>,
    score: HashMap<Hash, u64>,
    /// Blocks that are a parent of some block in the set.
    has_children: HashSet<Hash>,
}

impl CanonicalDag {
    /// Build from blocks given in any order.
    pub fn new(nodes: impl IntoIterator<Item = (Hash, DagNode)>) -> Self {
        let nodes: HashMap<Hash, DagNode> = nodes.into_iter().collect();
        let mut dag = Self {
            nodes,
            ..Default::default()
        };

        // Parents first (Kahn's algorithm over parents inside the set). Work and
        // score are functions of the DAG, so the visiting order does not matter.
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
        let mut waiting: HashMap<Hash, usize> = HashMap::new();
        for (hash, node) in &dag.nodes {
            let inside: Vec<Hash> = dag.in_set_parents(node).copied().collect();
            for parent in &inside {
                children.entry(*parent).or_default().push(*hash);
            }
            waiting.insert(*hash, inside.len());
        }
        dag.has_children = children.keys().copied().collect();
        let mut ready: VecDeque<Hash> = waiting
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(h, _)| *h)
            .collect();
        while let Some(hash) = ready.pop_front() {
            let node = &dag.nodes[&hash];
            let parents: Vec<Hash> = dag.in_set_parents(node).copied().collect();
            let work = parents.iter().map(|p| dag.work[p]).max().unwrap_or(0)
                + u128::from(node.difficulty.max(1));
            let score = parents.iter().map(|p| dag.score[p]).max().unwrap_or(0) + 1;
            dag.work.insert(hash, work);
            dag.score.insert(hash, score);
            for child in children.get(&hash).into_iter().flatten() {
                let n = waiting.get_mut(child).expect("child is in the set");
                *n -= 1;
                if *n == 0 {
                    ready.push_back(*child);
                }
            }
        }
        dag
    }

    fn in_set_parents<'a>(&'a self, node: &'a DagNode) -> impl Iterator<Item = &'a Hash> + 'a {
        node.parents.iter().filter(|p| self.nodes.contains_key(*p))
    }

    /// Cumulative work of a block in this set.
    pub fn work(&self, hash: &Hash) -> Option<u128> {
        self.work.get(hash).copied()
    }

    /// Score (longest parent path, counting the block) of a block in this set.
    pub fn score(&self, hash: &Hash) -> Option<u64> {
        self.score.get(hash).copied()
    }

    fn key(&self, hash: &Hash) -> ForkChoiceKey {
        (
            self.work.get(hash).copied().unwrap_or(0),
            self.score.get(hash).copied().unwrap_or(0),
            Reverse(self.nodes.get(hash).map_or(0, |n| n.timestamp)),
            Reverse(*hash),
        )
    }

    /// The parent ranked first by fork choice. `None` for a block with no parent in
    /// the set (genesis, or the oldest retained blocks).
    pub fn selected_parent(&self, hash: &Hash) -> Option<Hash> {
        let node = self.nodes.get(hash)?;
        self.in_set_parents(node)
            .copied()
            .max_by_key(|p| self.key(p))
    }

    /// The tip (a block no block in the set names as parent) ranked first by fork
    /// choice. `None` for an empty set.
    pub fn best_tip(&self) -> Option<Hash> {
        self.nodes
            .keys()
            .filter(|h| !self.has_children.contains(*h))
            .copied()
            .max_by_key(|h| self.key(h))
    }

    /// Selected parents from `tip` back to a block with none, oldest first.
    pub fn selected_chain(&self, tip: &Hash) -> Vec<Hash> {
        if !self.nodes.contains_key(tip) {
            return Vec::new();
        }
        let mut chain = vec![*tip];
        while let Some(parent) = self.selected_parent(chain.last().expect("not empty")) {
            chain.push(parent);
        }
        chain.reverse();
        chain
    }

    /// The canonical order of `tip` and every block in its past: each chain block
    /// after its merge set, the merge set by work then hash. Empty if `tip` is not
    /// in the set.
    pub fn order(&self, tip: &Hash) -> Vec<Hash> {
        let mut order = Vec::new();
        let mut ordered: HashSet<Hash> = HashSet::new();
        for chain_block in self.selected_chain(tip) {
            // Blocks in the chain block's past that the selected parent's order does
            // not hold yet. That order holds the selected parent and all its past.
            let mut merge_set: HashSet<Hash> = HashSet::new();
            let mut stack: Vec<Hash> = self
                .in_set_parents(&self.nodes[&chain_block])
                .copied()
                .collect();
            while let Some(hash) = stack.pop() {
                if ordered.contains(&hash) || !merge_set.insert(hash) {
                    continue;
                }
                stack.extend(self.in_set_parents(&self.nodes[&hash]).copied());
            }
            let mut merge_set: Vec<Hash> = merge_set.into_iter().collect();
            merge_set.sort_by_key(|h| (self.work[h], *h));
            for hash in merge_set.into_iter().chain([chain_block]) {
                ordered.insert(hash);
                order.push(hash);
            }
        }
        order
    }

    /// The order state follows: the order of the best tip. Blocks outside its past
    /// (on other tips) are not in it yet; a later block that merges them adds them.
    pub fn canonical_order(&self) -> Vec<Hash> {
        self.best_tip()
            .map(|tip| self.order(&tip))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::BlockHeader;
    use crate::consensus::GhostDAG;
    use crate::types::StreamType;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};

    const T0: u64 = 1_800_000_000;

    fn block(parents: Vec<Hash>, number: u64, difficulty: u64, timestamp: u64) -> Block {
        let mut header = BlockHeader::new(
            parents,
            number,
            StreamType::StreamA,
            difficulty,
            1_000_000_000,
        );
        header.timestamp = timestamp;
        Block::new(header, vec![])
    }

    fn dag_of(blocks: &[Block]) -> CanonicalDag {
        CanonicalDag::new(blocks.iter().map(DagNode::of))
    }

    /// A random DAG in creation order: each block names one to three of the six
    /// newest blocks as parents, like miners building on several tips.
    fn random_dag(seed: u64, n: u64) -> Vec<Block> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut blocks = vec![block(vec![], 0, 1, T0)];
        for number in 1..n {
            let window = blocks.len().min(6);
            let recent = &blocks[blocks.len() - window..];
            let count = rng.gen_range(1..=window.min(3));
            let parents = recent
                .choose_multiple(&mut rng, count)
                .map(|b| b.hash)
                .collect();
            let difficulty = rng.gen_range(1..=100);
            let timestamp = T0 + rng.gen_range(0..1_000);
            blocks.push(block(parents, number, difficulty, timestamp));
        }
        blocks
    }

    fn tips(dag: &CanonicalDag, blocks: &[Block]) -> Vec<Hash> {
        blocks
            .iter()
            .map(|b| b.hash)
            .filter(|h| !dag.has_children.contains(h))
            .collect()
    }

    #[test]
    fn linear_chain_is_ordered_by_height() {
        let g = block(vec![], 0, 1, T0);
        let a = block(vec![g.hash], 1, 5, T0 + 1);
        let b = block(vec![a.hash], 2, 5, T0 + 2);
        let dag = dag_of(&[b.clone(), g.clone(), a.clone()]);
        assert_eq!(dag.best_tip(), Some(b.hash));
        assert_eq!(dag.canonical_order(), vec![g.hash, a.hash, b.hash]);
        assert_eq!(dag.work(&b.hash), Some(11));
        assert_eq!(dag.score(&b.hash), Some(3));
    }

    #[test]
    fn merging_block_orders_its_selected_parent_first() {
        let g = block(vec![], 0, 1, T0);
        let light = block(vec![g.hash], 1, 10, T0 + 1);
        let heavy = block(vec![g.hash], 1, 50, T0 + 2);
        // Listed first, but lighter: the order of the parent list does not matter.
        let merge = block(vec![light.hash, heavy.hash], 2, 5, T0 + 3);
        let dag = dag_of(&[g.clone(), light.clone(), heavy.clone(), merge.clone()]);
        assert_eq!(dag.selected_parent(&merge.hash), Some(heavy.hash));
        assert_eq!(
            dag.selected_chain(&merge.hash),
            vec![g.hash, heavy.hash, merge.hash]
        );
        assert_eq!(
            dag.order(&merge.hash),
            vec![g.hash, heavy.hash, light.hash, merge.hash]
        );
    }

    #[test]
    fn ties_break_by_score_then_timestamp_then_hash() {
        let g = block(vec![], 0, 1, T0);
        // Equal work (11): the longer path wins, although its tip is newer.
        let p = block(vec![g.hash], 1, 5, T0 + 5);
        let q = block(vec![p.hash], 2, 5, T0 + 6);
        let r = block(vec![g.hash], 1, 10, T0 + 1);
        let dag = dag_of(&[g.clone(), p, q.clone(), r]);
        assert_eq!(dag.best_tip(), Some(q.hash));

        // Equal work and score: the older block wins.
        let older = block(vec![g.hash], 1, 10, T0 + 1);
        let newer = block(vec![g.hash], 1, 10, T0 + 2);
        let dag = dag_of(&[g.clone(), older.clone(), newer]);
        assert_eq!(dag.best_tip(), Some(older.hash));

        // Equal work, score and time: the lower hash wins.
        let x = block(vec![g.hash], 1, 10, T0 + 5);
        let y = block(vec![g.hash], 2, 10, T0 + 5);
        let dag = dag_of(&[g, x.clone(), y.clone()]);
        assert_eq!(dag.best_tip(), Some(x.hash.min(y.hash)));
    }

    #[test]
    fn late_side_block_is_merged_not_inserted() {
        let g = block(vec![], 0, 1, T0);
        let a = block(vec![g.hash], 1, 10, T0 + 1);
        let b = block(vec![a.hash], 2, 10, T0 + 2);
        let side = block(vec![g.hash], 1, 3, T0 + 1);

        // Until a block merges it, the side block is a losing tip, outside the order.
        let dag = dag_of(&[g.clone(), a.clone(), b.clone(), side.clone()]);
        assert_eq!(dag.best_tip(), Some(b.hash));
        assert_eq!(dag.canonical_order(), vec![g.hash, a.hash, b.hash]);

        // The next block merges it: it comes after everything already ordered.
        let c = block(vec![b.hash, side.hash], 3, 10, T0 + 3);
        let dag = dag_of(&[g.clone(), a.clone(), b.clone(), side.clone(), c.clone()]);
        assert_eq!(
            dag.canonical_order(),
            vec![g.hash, a.hash, b.hash, side.hash, c.hash]
        );
    }

    #[test]
    fn parents_outside_the_set_are_ignored() {
        let g = block(vec![], 0, 1, T0);
        let a = block(vec![g.hash], 1, 10, T0 + 1);
        let b = block(vec![a.hash], 2, 10, T0 + 2);
        // Genesis pruned: `a` is the oldest block kept.
        let dag = dag_of(&[a.clone(), b.clone()]);
        assert_eq!(dag.selected_parent(&a.hash), None);
        assert_eq!(dag.canonical_order(), vec![a.hash, b.hash]);
        assert_eq!(dag.work(&b.hash), Some(20));
        assert!(CanonicalDag::default().canonical_order().is_empty());
        assert!(dag.order(&g.hash).is_empty());
    }

    #[test]
    fn order_does_not_depend_on_arrival_order() {
        for seed in 0..20 {
            let blocks = random_dag(seed, 40);
            let expected = dag_of(&blocks).canonical_order();
            assert!(!expected.is_empty());
            let mut rng = StdRng::seed_from_u64(seed + 1_000);
            for _ in 0..5 {
                let mut shuffled = blocks.clone();
                shuffled.shuffle(&mut rng);
                assert_eq!(dag_of(&shuffled).canonical_order(), expected, "seed {seed}");
            }
        }
    }

    #[test]
    fn order_is_the_tips_past_parents_first() {
        for seed in 0..20 {
            let blocks = random_dag(seed, 40);
            let by_hash: HashMap<Hash, &Block> = blocks.iter().map(|b| (b.hash, b)).collect();
            let dag = dag_of(&blocks);
            for tip in blocks.iter().map(|b| b.hash) {
                let order = dag.order(&tip);
                let mut past = HashSet::new();
                let mut stack = vec![tip];
                while let Some(h) = stack.pop() {
                    if past.insert(h) {
                        stack.extend(by_hash[&h].header.parent_hashes.iter().copied());
                    }
                }
                // Each block of the tip's past exactly once, the tip last.
                assert_eq!(order.len(), past.len(), "seed {seed}");
                assert_eq!(order.iter().copied().collect::<HashSet<_>>(), past);
                assert_eq!(order.last(), Some(&tip));
                // Parents before children.
                let position: HashMap<Hash, usize> =
                    order.iter().enumerate().map(|(i, h)| (*h, i)).collect();
                for h in &order {
                    for p in &by_hash[h].header.parent_hashes {
                        assert!(position[p] < position[h], "seed {seed}");
                    }
                }
            }
        }
    }

    /// D3b-3 relies on this: a block that extends the best tip only appends to the
    /// order, so the node executes the new blocks and nothing else.
    #[test]
    fn extending_the_best_tip_only_appends() {
        for seed in 0..20 {
            let mut blocks = random_dag(seed, 40);
            let mut rng = StdRng::seed_from_u64(seed + 2_000);
            for i in 0..10 {
                let dag = dag_of(&blocks);
                let before = dag.canonical_order();
                let best = dag.best_tip().unwrap();
                // A miner builds on up to four tips, the best one among them.
                let mut parents = tips(&dag, &blocks);
                parents.retain(|h| *h != best);
                parents.shuffle(&mut rng);
                parents.truncate(3);
                parents.push(best);
                let next = block(parents, 100 + i, rng.gen_range(1..=100), T0 + 2_000 + i);
                blocks.push(next.clone());

                let after = dag_of(&blocks).canonical_order();
                assert_eq!(after.last(), Some(&next.hash));
                assert_eq!(&after[..before.len()], &before[..], "seed {seed}");
            }
        }
    }

    /// The order ranks blocks the way GhostDAG's fork choice does (D8).
    #[test]
    fn work_and_best_tip_match_ghostdag() {
        for seed in 0..10 {
            let blocks = random_dag(seed, 30);
            let mut ghostdag = GhostDAG::new();
            for b in &blocks {
                ghostdag.add_block(b).unwrap();
            }
            let dag = dag_of(&blocks);
            for b in &blocks {
                assert_eq!(ghostdag.get_blue_work(&b.hash), dag.work(&b.hash));
                assert_eq!(ghostdag.get_blue_score(&b.hash), dag.score(&b.hash));
            }
            assert_eq!(
                ghostdag.get_tips().first().copied(),
                dag.best_tip(),
                "seed {seed}"
            );
        }
    }
}
