//! GHOSTDAG k-cluster classification (Fork 3). Not used by consensus yet: today it
//! only replays stored DAGs to measure anticone sizes before k is chosen
//! (`examples/ghostdag_shadow.rs`, shadow mode in `docs/D3C_FORK_CHOICE_REVIEW.md`).
//!
//! A block's selected parent is its parent with the most blue work. The blocks in its
//! past outside the selected parent's past (the merge set) are taken parents first,
//! by height then hash, and each is blue only if both hold, as in Kaspa's GHOSTDAG:
//!
//! 1. at most k blue blocks are in its anticone;
//! 2. no blue block in its anticone already has k blue blocks in its own anticone.
//!
//! Blue work is the selected parent's blue work, plus the own work of the blue
//! merge-set blocks, plus the block's own work (Fork 1's `own_work`). Each block
//! stores only the blue anticone sizes it changed; a size is found by walking the
//! selected chain back to the nearest block that stored it.

use super::order::DagNode;
use crate::types::Hash;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

/// k with no bound: every block is blue, the classification only measures.
pub const UNBOUNDED: usize = usize::MAX;

/// The classification of one block.
#[derive(Debug, Clone, Default)]
pub struct BlueData {
    /// `None` for a block with no parent in the set.
    pub selected_parent: Option<Hash>,
    /// Blue blocks this block adds: its selected parent first, then the blue
    /// merge-set blocks in the order they were taken.
    pub mergeset_blues: Vec<Hash>,
    /// Red merge-set blocks, in the order they were taken.
    pub mergeset_reds: Vec<Hash>,
    /// Blue anticone sizes, in this block's context, of the blocks it changed.
    pub blues_anticone_sizes: HashMap<Hash, usize>,
    pub blue_work: u128,
    /// Longest parent path (0 with no parent in the set), the same as the block number.
    pub height: u64,
}

/// One merge-set block as classified, for shadow-mode statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub hash: Hash,
    pub blue: bool,
    /// The smallest k that keeps this block blue, given the blocks taken before it:
    /// its blue anticone size, each blue block in that anticone's size plus one, and
    /// the blues already added. Exact when k is `UNBOUNDED`; for a red block it is
    /// only the part found before the check stopped.
    pub needs_k: usize,
    /// How far below the selected parent's height the check read: the selected
    /// parent's height minus the lowest height among the chain blocks it walked and
    /// the blues it compared. A rule that stops the check at a fixed depth must
    /// allow at least this (Fork 3 build, "red by depth"). For a red block it is
    /// only as deep as the check got before it stopped.
    pub depth: u64,
}

/// A set of classified blocks, inserted parents first.
#[derive(Debug, Clone)]
pub struct KCluster {
    k: usize,
    nodes: HashMap<Hash, DagNode>,
    data: HashMap<Hash, BlueData>,
    has_child: HashSet<Hash>,
}

impl KCluster {
    pub fn new(k: usize) -> Self {
        Self {
            k,
            nodes: HashMap::new(),
            data: HashMap::new(),
            has_child: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn data(&self, hash: &Hash) -> Option<&BlueData> {
        self.data.get(hash)
    }

    pub fn node(&self, hash: &Hash) -> Option<&DagNode> {
        self.nodes.get(hash)
    }

    /// Fork-choice rank by blue work, the same order as `order::ForkChoiceKey`.
    fn key(&self, hash: &Hash) -> (u128, u64, Reverse<u64>, Reverse<Hash>) {
        let d = &self.data[hash];
        (
            d.blue_work,
            d.height,
            Reverse(self.nodes[hash].timestamp),
            Reverse(*hash),
        )
    }

    fn parents<'a>(&'a self, hash: &Hash) -> impl Iterator<Item = &'a Hash> + 'a {
        self.nodes
            .get(hash)
            .map(|n| n.parents.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(move |p| self.data.contains_key(*p))
    }

    /// Whether `a` is `b` or in its past. Walks `b`'s past only down to `a`'s height.
    fn is_ancestor(&self, a: &Hash, b: &Hash) -> bool {
        if a == b {
            return true;
        }
        let Some(floor) = self.data.get(a).map(|d| d.height) else {
            return false;
        };
        let mut seen: HashSet<Hash> = HashSet::new();
        let mut stack = vec![*b];
        while let Some(h) = stack.pop() {
            for p in self.parents(&h) {
                if p == a {
                    return true;
                }
                if self.data[p].height > floor && seen.insert(*p) {
                    stack.push(*p);
                }
            }
        }
        false
    }

    /// The tip ranked first by blue work.
    pub fn best_tip(&self) -> Option<Hash> {
        self.data
            .keys()
            .filter(|h| !self.has_child.contains(*h))
            .copied()
            .max_by_key(|h| self.key(h))
    }

    /// Selected parents from `tip` back to a block with none, newest first.
    pub fn selected_chain(&self, tip: &Hash) -> Vec<Hash> {
        let mut chain = Vec::new();
        let mut next = self.data.get(tip).map(|_| *tip);
        while let Some(h) = next {
            chain.push(h);
            next = self.data[&h].selected_parent;
        }
        chain
    }

    /// The red blocks in `tip`'s past: those its selected chain marked red.
    pub fn reds(&self, tip: &Hash) -> Vec<Hash> {
        self.selected_chain(tip)
            .iter()
            .flat_map(|h| self.data[h].mergeset_reds.iter().copied())
            .collect()
    }

    /// Classify a block whose parents in the set are all classified. Parents outside
    /// the set are ignored. Returns the merge-set blocks as they were taken. A block
    /// already in the set is left as it is.
    pub fn insert(&mut self, hash: Hash, node: DagNode) -> Vec<Candidate> {
        if self.data.contains_key(&hash) {
            return Vec::new();
        }
        let parents: Vec<Hash> = node
            .parents
            .iter()
            .filter(|p| self.data.contains_key(*p))
            .copied()
            .collect();
        let own = node.own_work();
        let Some(sp) = parents.iter().copied().max_by_key(|p| self.key(p)) else {
            self.nodes.insert(hash, node);
            self.data.insert(
                hash,
                BlueData {
                    blue_work: own,
                    ..BlueData::default()
                },
            );
            return Vec::new();
        };
        let height = parents
            .iter()
            .map(|p| self.data[p].height)
            .max()
            .unwrap_or(0)
            + 1;

        let mut new = BlueData {
            selected_parent: Some(sp),
            mergeset_blues: vec![sp],
            blues_anticone_sizes: HashMap::from([(sp, 0)]),
            height,
            ..BlueData::default()
        };
        let mut taken = Vec::new();
        let mut work = self.data[&sp].blue_work;
        let sp_height = self.data[&sp].height;
        for candidate in self.merge_set(sp, &parents) {
            let mut lowest = sp_height;
            let checked = self.check(&new, &candidate, &mut lowest);
            let depth = sp_height - lowest;
            match checked {
                Ok((size, sizes, needs_k)) => {
                    new.mergeset_blues.push(candidate);
                    new.blues_anticone_sizes.insert(candidate, size);
                    for (peer, peer_size) in sizes {
                        new.blues_anticone_sizes.insert(peer, peer_size + 1);
                    }
                    work = work.saturating_add(self.nodes[&candidate].own_work());
                    taken.push(Candidate {
                        hash: candidate,
                        blue: true,
                        needs_k,
                        depth,
                    });
                }
                Err(needs_k) => {
                    new.mergeset_reds.push(candidate);
                    taken.push(Candidate {
                        hash: candidate,
                        blue: false,
                        needs_k,
                        depth,
                    });
                }
            }
        }
        new.blue_work = work.saturating_add(own);
        for p in &parents {
            self.has_child.insert(*p);
        }
        self.nodes.insert(hash, node);
        self.data.insert(hash, new);
        taken
    }

    /// The merge set of a block with these parents and selected parent `sp`, parents
    /// first (height, then hash).
    fn merge_set(&self, sp: Hash, parents: &[Hash]) -> Vec<Hash> {
        // `sp`'s past, found in falling height order as deep as needed: heights fall
        // along every parent edge, so once every block at least as high as `x` is
        // taken, whether `x` is in that past is known.
        let mut sp_past: HashSet<Hash> = HashSet::new();
        let mut seen: HashSet<Hash> = HashSet::from([sp]);
        let mut frontier: BinaryHeap<(u64, Hash)> = BinaryHeap::from([(self.data[&sp].height, sp)]);
        let mut in_sp_past = |x: &Hash, height: u64| {
            while frontier.peek().is_some_and(|(h, _)| *h >= height) {
                let (_, next) = frontier.pop().expect("peeked");
                sp_past.insert(next);
                for p in self.parents(&next) {
                    if seen.insert(*p) {
                        frontier.push((self.data[p].height, *p));
                    }
                }
            }
            sp_past.contains(x)
        };

        let mut found: HashSet<Hash> = HashSet::new();
        let mut stack: Vec<Hash> = parents.iter().copied().filter(|p| *p != sp).collect();
        while let Some(h) = stack.pop() {
            if in_sp_past(&h, self.data[&h].height) || !found.insert(h) {
                continue;
            }
            stack.extend(self.parents(&h).copied());
        }
        let mut found: Vec<Hash> = found.into_iter().collect();
        found.sort_by_key(|h| (self.data[h].height, *h));
        found
    }

    /// Blue anticone size of a blue block in the context of `context` (a block being
    /// classified), from the nearest block on its selected chain that stored it.
    fn blue_anticone_size(&self, block: &Hash, context: &BlueData) -> usize {
        let mut ctx = context;
        loop {
            if let Some(size) = ctx.blues_anticone_sizes.get(block) {
                return *size;
            }
            match ctx.selected_parent {
                Some(sp) => ctx = &self.data[&sp],
                // A block with no parent in the set: nothing was stored past here.
                None => return 0,
            }
        }
    }

    /// Kaspa's blue candidate check against the block being classified (`new`). On
    /// blue: the candidate's blue anticone size, the sizes of the blue blocks in that
    /// anticone, and the k it needs. On red: the k it would have needed, as far as
    /// the check got. Either way `lowest` is lowered to the lowest height it read.
    #[allow(clippy::type_complexity)]
    fn check(
        &self,
        new: &BlueData,
        candidate: &Hash,
        lowest: &mut u64,
    ) -> Result<(usize, HashMap<Hash, usize>, usize), usize> {
        let k = self.k;
        // At most k blues besides the selected parent.
        let mut needs_k = new.mergeset_blues.len();
        if needs_k > k {
            return Err(needs_k);
        }
        let mut sizes: HashMap<Hash, usize> = HashMap::new();
        let mut size = 0usize;
        let mut chain_block: Option<Hash> = None;
        let mut ctx = new;
        loop {
            // Every blue block left is in the past of this chain block, so in the
            // candidate's past too.
            if chain_block.is_some_and(|h| self.is_ancestor(&h, candidate)) {
                return Ok((size, sizes, needs_k));
            }
            for peer in &ctx.mergeset_blues {
                // The ancestor walk reads the candidate's past down to here.
                *lowest = (*lowest).min(self.data[peer].height);
                if self.is_ancestor(peer, candidate) {
                    continue;
                }
                // Processed parents first, so a blue block cannot be in the
                // candidate's future: `peer` is in its anticone.
                let peer_size = self.blue_anticone_size(peer, new);
                sizes.insert(*peer, peer_size);
                size += 1;
                needs_k = needs_k.max(size).max(peer_size.saturating_add(1));
                if size > k || peer_size >= k {
                    return Err(needs_k);
                }
            }
            match ctx.selected_parent {
                Some(sp) => {
                    chain_block = Some(sp);
                    ctx = &self.data[&sp];
                    *lowest = (*lowest).min(ctx.height);
                }
                None => return Ok((size, sizes, needs_k)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::StreamType;

    fn h(n: u8) -> Hash {
        Hash([n; 32])
    }

    fn node(parents: &[u8], timestamp: u64) -> DagNode {
        DagNode {
            parents: parents.iter().map(|p| h(*p)).collect(),
            stream: StreamType::StreamA,
            difficulty: 1,
            timestamp,
        }
    }

    /// Blue set of `tip`: its selected chain and their blue merge sets.
    fn blue_set(dag: &KCluster, tip: &Hash) -> HashSet<Hash> {
        dag.selected_chain(tip)
            .iter()
            .flat_map(|c| {
                std::iter::once(*c).chain(dag.data(c).unwrap().mergeset_blues.iter().copied())
            })
            .collect()
    }

    fn is_k_cluster(dag: &KCluster, blue: &HashSet<Hash>, k: usize) -> bool {
        blue.iter().all(|x| {
            blue.iter()
                .filter(|y| *y != x && !dag.is_ancestor(x, y) && !dag.is_ancestor(y, x))
                .count()
                <= k
        })
    }

    #[test]
    fn a_chain_is_all_blue_and_counts_all_work() {
        let mut dag = KCluster::new(2);
        dag.insert(h(1), node(&[], 1));
        for n in 2..=20u8 {
            assert!(dag.insert(h(n), node(&[n - 1], u64::from(n))).is_empty());
        }
        assert_eq!(dag.data(&h(20)).unwrap().blue_work, 20);
        assert!(dag.reds(&h(20)).is_empty());
        assert_eq!(dag.best_tip(), Some(h(20)));
    }

    /// k + 1 parallel blocks each have k in their anticone, so all stay blue; k + 2
    /// make exactly one red, and its work is not counted.
    #[test]
    fn k_plus_two_parallel_blocks_make_one_red() {
        let k = 3;
        for siblings in [k + 1, k + 2] {
            let mut dag = KCluster::new(k);
            dag.insert(h(1), node(&[], 1));
            let ids: Vec<u8> = (10..10 + siblings as u8).collect();
            for id in &ids {
                dag.insert(h(*id), node(&[1], u64::from(*id)));
            }
            let taken = dag.insert(h(99), node(&ids, 100));
            let reds = dag.reds(&h(99));
            let expected_reds = siblings - (k + 1);
            assert_eq!(reds.len(), expected_reds, "{siblings} siblings");
            assert_eq!(taken.iter().filter(|c| !c.blue).count(), expected_reds);
            let blue_blocks = 1 + (siblings - expected_reds) + 1;
            assert_eq!(dag.data(&h(99)).unwrap().blue_work, blue_blocks as u128);
        }
    }

    /// Smallest case where only condition 2 turns a block red (found by search, k = 2).
    /// Without it, b2 would be blue and b1 would have 3 blues in its anticone.
    #[test]
    fn a_blue_with_k_in_its_anticone_turns_the_candidate_red() {
        let (g, b0, b1, b2, b3, b4) = (1, 2, 3, 4, 5, 6);
        let mut dag = KCluster::new(2);
        dag.insert(h(g), node(&[], 1));
        dag.insert(h(b0), node(&[g], 2));
        dag.insert(h(b1), node(&[g], 3));
        dag.insert(h(b2), node(&[b0, g], 6));
        dag.insert(h(b3), node(&[b0], 5)); // older than b2, so b4 selects it
        let taken = dag.insert(h(b4), node(&[b1, b2, b3], 7));
        assert_eq!(dag.data(&h(b4)).unwrap().selected_parent, Some(h(b3)));
        assert_eq!(
            taken,
            vec![
                // Settled at g, two below b3.
                Candidate {
                    hash: h(b1),
                    blue: true,
                    needs_k: 2,
                    depth: 2
                },
                // Its own anticone is {b1, b3}, two blues, but b1 already has 2.
                // Stopped at b1, one below b3.
                Candidate {
                    hash: h(b2),
                    blue: false,
                    needs_k: 3,
                    depth: 1
                },
            ]
        );
        assert!(is_k_cluster(&dag, &blue_set(&dag, &h(b4)), 2));
    }

    #[test]
    fn unbounded_k_keeps_everything_blue_and_reports_the_k_needed() {
        let mut dag = KCluster::new(UNBOUNDED);
        dag.insert(h(1), node(&[], 1));
        for id in 10..15u8 {
            dag.insert(h(id), node(&[1], u64::from(id)));
        }
        let taken = dag.insert(h(99), node(&[10, 11, 12, 13, 14], 100));
        assert!(taken.iter().all(|c| c.blue));
        // The last of 5 parallel blocks has the other 4 in its anticone.
        assert_eq!(taken.iter().map(|c| c.needs_k).max(), Some(4));
        // Each check settles at genesis, one below the selected parent.
        assert!(taken.iter().all(|c| c.depth == 1));
        assert_eq!(dag.data(&h(99)).unwrap().blue_work, 7);
    }

    /// The check walks the selected chain back to where the side branch left it.
    #[test]
    fn depth_reaches_the_block_the_side_branch_forked_from() {
        let mut dag = KCluster::new(UNBOUNDED);
        dag.insert(h(1), node(&[], 1));
        for n in 2..=12u8 {
            dag.insert(h(n), node(&[n - 1], u64::from(n)));
        }
        // A side block on h(3), height 2; the chain tip h(12) is at height 11.
        dag.insert(h(50), node(&[3], 50));
        let taken = dag.insert(h(99), node(&[12, 50], 99));
        assert_eq!(dag.data(&h(99)).unwrap().selected_parent, Some(h(12)));
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].hash, h(50));
        assert_eq!(taken[0].depth, 11 - 2);
    }

    /// On random DAGs the blue set of every block is a k-cluster.
    #[test]
    fn random_dags_give_k_clusters() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move |m: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % m as u64) as usize
        };
        for round in 0..200 {
            let k = round % 5;
            let n = 3 + next(40);
            let mut blocks: Vec<(u8, Vec<u8>)> = vec![(0, vec![])];
            for i in 1..n as u8 {
                let lo = i.saturating_sub(6);
                let want = 1 + next(3);
                let mut ps: Vec<u8> = (0..want)
                    .map(|_| lo + next((i - lo) as usize) as u8)
                    .collect();
                ps.sort_unstable();
                ps.dedup();
                blocks.push((i, ps));
            }
            let mut dag = KCluster::new(k);
            for (id, ps) in &blocks {
                dag.insert(h(*id), node(ps, u64::from(*id)));
            }
            for (id, _) in &blocks {
                assert!(
                    is_k_cluster(&dag, &blue_set(&dag, &h(*id)), k),
                    "round {round}, k {k}, block {id}"
                );
            }
        }
    }
}
