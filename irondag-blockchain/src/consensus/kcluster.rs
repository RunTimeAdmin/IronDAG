//! GHOSTDAG k-cluster classification (Fork 3). `CanonicalDag` keeps the node's blocks
//! in a `KCluster` with k = `KCLUSTER_K` and the depth bound `KCLUSTER_DEPTH`; the
//! shadow tool (`examples/ghostdag_shadow.rs`) replays stored DAGs through one with
//! other values to measure anticone sizes.
//!
//! A block's selected parent is its parent with the most blue work. The blocks in its
//! past outside the selected parent's past (the merge set) are taken parents first,
//! by height then hash, and each is blue only if both hold, as in Kaspa's GHOSTDAG:
//!
//! 1. at most k blue blocks are in its anticone;
//! 2. no blue block in its anticone already has k blue blocks in its own anticone.
//!
//! Red by depth: a candidate whose check has to read a block more than the depth
//! bound below the selected parent's height is red. That keeps the check's cost
//! bounded per block, and it is a function of the DAG alone, so every node agrees.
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

/// Depth with no bound: the check reads as deep as it needs.
pub const UNBOUNDED_DEPTH: u64 = u64::MAX;

/// k of the consensus rule (Fork 3; 16 in era 3, 24 from era 4). Twice the highest k
/// any merged block needed in steady state on the 24-hour 3-node run (12), from three
/// shadow readings (`docs/fork2-shadow/`). Changing it is a hard fork. Measure it again
/// with more than about 5 miners, with GPU or ASIC miners on either stream, after a
/// change to the parent limit, or when the p99 a merged block needs goes above 8.
pub const KCLUSTER_K: usize = 24;

/// Depth bound of the consensus rule (Fork 3): a candidate whose check reads more
/// than this many heights below the selected parent is red. Equal to `MERGE_DEPTH`;
/// the deepest check measured on the testnet was 49. Changing it is a hard fork.
pub const KCLUSTER_DEPTH: u64 = 200;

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
    /// Rewards of the blue blocks in this block's past and its own (`DagNode::reward`).
    pub rewards: u128,
    /// Longest parent path (0 with no parent in the set), the same as the block number.
    pub height: u64,
    /// Blue blocks in this block's past, counting the block itself.
    pub blue_count: u64,
    /// Red blocks in this block's past.
    pub red_count: u64,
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
    depth: u64,
    nodes: HashMap<Hash, DagNode>,
    data: HashMap<Hash, BlueData>,
    /// How many blocks in the set name each block as a parent.
    child_count: HashMap<Hash, usize>,
    /// Blocks that no block in the set names as a parent.
    tips: HashSet<Hash>,
}

impl KCluster {
    /// An empty set classifying with `k` and the depth bound `depth`.
    pub fn new(k: usize, depth: u64) -> Self {
        Self {
            k,
            depth,
            nodes: HashMap::new(),
            data: HashMap::new(),
            child_count: HashMap::new(),
            tips: HashSet::new(),
        }
    }

    /// Whether the block is in the set.
    pub fn contains(&self, hash: &Hash) -> bool {
        self.data.contains_key(hash)
    }

    /// Whether a block in the set names `hash` as a parent, also when `hash` is not
    /// in the set itself (`child_count` counts only parents that are). Reads every
    /// block: only for a block that arrives after its child, which the chain never
    /// lets in.
    pub fn names_parent(&self, hash: &Hash) -> bool {
        self.nodes.values().any(|n| n.parents.contains(hash))
    }

    /// The blocks no block in the set names as a parent.
    pub fn tips(&self) -> &HashSet<Hash> {
        &self.tips
    }

    /// How many blocks in the set name the block as a parent.
    pub fn child_count(&self, hash: &Hash) -> usize {
        self.child_count.get(hash).copied().unwrap_or(0)
    }

    /// The blocks of the set, to build it again.
    pub fn into_nodes(self) -> impl Iterator<Item = (Hash, DagNode)> {
        self.nodes.into_iter()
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

    /// The parents of a block that are in the set.
    pub fn parents<'a>(&'a self, hash: &Hash) -> impl Iterator<Item = &'a Hash> + 'a {
        self.nodes
            .get(hash)
            .map(|n| n.parents.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(move |p| self.data.contains_key(*p))
    }

    /// Whether `a` is `b` or in its past. Walks `b`'s past only down to `a`'s height.
    pub fn is_ancestor(&self, a: &Hash, b: &Hash) -> bool {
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
        self.tips.iter().copied().max_by_key(|h| self.key(h))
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

    /// Classify a block whose parents in the set are all classified, and add it.
    /// Parents outside the set are ignored. Returns the merge-set blocks as they were
    /// taken. A block already in the set is left as it is.
    pub fn insert(&mut self, hash: Hash, node: DagNode) -> Vec<Candidate> {
        if self.data.contains_key(&hash) {
            return Vec::new();
        }
        let (data, taken) = self.classify(&node);
        for p in node.parents.iter().filter(|p| self.data.contains_key(*p)) {
            *self.child_count.entry(*p).or_default() += 1;
            self.tips.remove(p);
        }
        self.tips.insert(hash);
        self.nodes.insert(hash, node);
        self.data.insert(hash, data);
        taken
    }

    /// Take a tip back out. Returns false, changing nothing, if the block is not a
    /// tip. No other block's classification refers to a tip, so nothing else moves.
    pub fn remove_tip(&mut self, hash: &Hash) -> bool {
        if !self.tips.remove(hash) {
            return false;
        }
        let node = self.nodes.remove(hash).expect("every tip is in the set");
        self.data.remove(hash);
        for parent in node.parents.iter().filter(|p| self.data.contains_key(*p)) {
            let count = self.child_count.get_mut(parent).expect("counted on insert");
            *count -= 1;
            if *count == 0 {
                self.child_count.remove(parent);
                self.tips.insert(*parent);
            }
        }
        true
    }

    /// The classification a block with this header would get, without adding it,
    /// and its merge-set blocks as they were taken.
    pub fn classify(&self, node: &DagNode) -> (BlueData, Vec<Candidate>) {
        let parents: Vec<Hash> = node
            .parents
            .iter()
            .filter(|p| self.data.contains_key(*p))
            .copied()
            .collect();
        let own = node.own_work();
        let Some(sp) = parents.iter().copied().max_by_key(|p| self.key(p)) else {
            let data = BlueData {
                blue_work: own,
                rewards: node.reward(0),
                blue_count: 1,
                ..BlueData::default()
            };
            return (data, Vec::new());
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
        let mut rewards = self.data[&sp].rewards;
        let sp_height = self.data[&sp].height;
        let floor = sp_height.saturating_sub(self.depth);
        for candidate in self.merge_set(sp, &parents) {
            let mut lowest = sp_height;
            let checked = self.check(&new, &candidate, floor, &mut lowest);
            let depth = sp_height - lowest;
            match checked {
                Ok((size, sizes, needs_k)) => {
                    new.mergeset_blues.push(candidate);
                    new.blues_anticone_sizes.insert(candidate, size);
                    for (peer, peer_size) in sizes {
                        new.blues_anticone_sizes.insert(peer, peer_size + 1);
                    }
                    let node = &self.nodes[&candidate];
                    work = work.saturating_add(node.own_work());
                    rewards = rewards.saturating_add(node.reward(self.data[&candidate].height));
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
        new.rewards = rewards.saturating_add(node.reward(height));
        let sp_data = &self.data[&sp];
        new.blue_count = sp_data.blue_count + new.mergeset_blues.len() as u64;
        new.red_count = sp_data.red_count + new.mergeset_reds.len() as u64;
        (new, taken)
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
    ///
    /// Red by depth: a block below `floor` (the selected parent's height minus the
    /// depth bound) that the check would have to read makes the candidate red.
    /// Every ancestor walk then stays at or above `floor`, since `is_ancestor`
    /// walks only down to the height of the block it looks for.
    #[allow(clippy::type_complexity)]
    fn check(
        &self,
        new: &BlueData,
        candidate: &Hash,
        floor: u64,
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
                let peer_height = self.data[peer].height;
                *lowest = (*lowest).min(peer_height);
                if peer_height < floor {
                    return Err(needs_k);
                }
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
                    if ctx.height < floor {
                        return Err(needs_k);
                    }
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
            hash_version: 1,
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
        let mut dag = KCluster::new(2, UNBOUNDED_DEPTH);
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
            let mut dag = KCluster::new(k, UNBOUNDED_DEPTH);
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
        let mut dag = KCluster::new(2, UNBOUNDED_DEPTH);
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
        let mut dag = KCluster::new(UNBOUNDED, UNBOUNDED_DEPTH);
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
        let mut dag = KCluster::new(UNBOUNDED, UNBOUNDED_DEPTH);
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
            let mut dag = KCluster::new(k, UNBOUNDED_DEPTH);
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

    /// Red by depth: the same side block is blue when the bound allows the depth
    /// its check reads (9) and red one below it.
    #[test]
    fn a_check_reading_below_the_depth_bound_makes_the_candidate_red() {
        for (depth, blue) in [(9, true), (8, false), (UNBOUNDED_DEPTH, true)] {
            let mut dag = KCluster::new(16, depth);
            dag.insert(h(1), node(&[], 1));
            for n in 2..=12u8 {
                dag.insert(h(n), node(&[n - 1], u64::from(n)));
            }
            dag.insert(h(50), node(&[3], 50));
            let taken = dag.insert(h(99), node(&[12, 50], 99));
            assert_eq!(taken.len(), 1);
            assert_eq!(taken[0].blue, blue, "depth bound {depth}");
            let data = dag.data(&h(99)).unwrap();
            // A red block's work does not count; the chain is 12 blocks of 1.
            assert_eq!(data.blue_work, if blue { 14 } else { 13 });
            assert_eq!(
                (data.blue_count, data.red_count),
                if blue { (14, 0) } else { (13, 1) }
            );
        }
    }

    /// Blue and red counts follow the selected chain; removing a tip restores the
    /// tip set and the classification of everything else.
    #[test]
    fn counts_and_tip_removal() {
        let mut dag = KCluster::new(2, UNBOUNDED_DEPTH);
        dag.insert(h(1), node(&[], 1));
        for id in 10..14u8 {
            dag.insert(h(id), node(&[1], u64::from(id)));
        }
        dag.insert(h(99), node(&[10, 11, 12, 13], 100));
        let data = dag.data(&h(99)).unwrap();
        // Genesis, the selected parent, two more blues and the block; one red.
        assert_eq!((data.blue_count, data.red_count), (5, 1));
        assert_eq!(dag.tips(), &HashSet::from([h(99)]));

        assert!(!dag.remove_tip(&h(10)), "not a tip");
        assert!(dag.remove_tip(&h(99)));
        assert_eq!(dag.tips().len(), 4);
        assert!(dag.data(&h(99)).is_none());
        // Adding it again classifies it the same way.
        dag.insert(h(99), node(&[10, 11, 12, 13], 100));
        assert_eq!(
            (
                dag.data(&h(99)).unwrap().blue_count,
                dag.data(&h(99)).unwrap().red_count
            ),
            (5, 1)
        );
    }

    /// The classification agrees with one written from the definition, with
    /// explicit past and anticone sets and no stored sizes, on random DAGs.
    #[test]
    fn classification_matches_the_definition() {
        fn past(dag: &KCluster, x: &Hash) -> HashSet<Hash> {
            let mut seen = HashSet::new();
            let mut stack: Vec<Hash> = dag.parents(x).copied().collect();
            while let Some(p) = stack.pop() {
                if seen.insert(p) {
                    stack.extend(dag.parents(&p).copied());
                }
            }
            seen
        }
        // The blues and reds a block's merge set gets, from the definition.
        fn reference(dag: &KCluster, block: &Hash, k: usize) -> (Vec<Hash>, Vec<Hash>) {
            let pasts: HashMap<Hash, HashSet<Hash>> =
                dag.data.keys().map(|x| (*x, past(dag, x))).collect();
            let anticone =
                |a: &Hash, b: &Hash| a != b && !pasts[a].contains(b) && !pasts[b].contains(a);
            let sp = dag.data(block).unwrap().selected_parent.unwrap();
            // The selected parent's blue set: its chain and their blue merge sets.
            let mut blue: HashSet<Hash> = dag
                .selected_chain(&sp)
                .iter()
                .flat_map(|c| {
                    std::iter::once(*c).chain(dag.data(c).unwrap().mergeset_blues.clone())
                })
                .collect();
            let mut merge: Vec<Hash> = pasts[block]
                .iter()
                .filter(|x| **x != sp && !pasts[&sp].contains(*x))
                .copied()
                .collect();
            merge.sort_by_key(|x| (dag.data(x).unwrap().height, *x));
            let (mut blues, mut reds) = (Vec::new(), Vec::new());
            for c in merge {
                let in_anticone: Vec<Hash> =
                    blue.iter().filter(|b| anticone(b, &c)).copied().collect();
                // Kaspa's cap: at most k + 1 merge-set blues, the selected parent
                // included, so with the candidate 1 + blues + 1 <= k + 1.
                let fits = blues.len() < k
                    && in_anticone.len() <= k
                    && in_anticone
                        .iter()
                        .all(|b| blue.iter().filter(|y| anticone(y, b)).count() < k);
                if fits {
                    blue.insert(c);
                    blues.push(c);
                } else {
                    reds.push(c);
                }
            }
            (blues, reds)
        }

        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move |m: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % m as u64) as usize
        };
        let mut reds_seen = 0;
        for round in 0..120 {
            let k = round % 7;
            let n = 3 + next(30);
            let mut dag = KCluster::new(k, UNBOUNDED_DEPTH);
            dag.insert(h(0), node(&[], 0));
            for i in 1..n as u8 {
                let lo = i.saturating_sub(7);
                let mut ps: Vec<u8> = (0..1 + next(4))
                    .map(|_| lo + next((i - lo) as usize) as u8)
                    .collect();
                ps.sort_unstable();
                ps.dedup();
                dag.insert(h(i), node(&ps, u64::from(i)));
                let data = dag.data(&h(i)).unwrap();
                let (blues, reds) = reference(&dag, &h(i), k);
                assert_eq!(
                    &data.mergeset_blues[1..],
                    &blues[..],
                    "round {round}, k {k}, block {i}"
                );
                assert_eq!(data.mergeset_reds, reds, "round {round}, k {k}, block {i}");
                reds_seen += reds.len();
            }
        }
        assert!(reds_seen > 50, "the DAGs did make red blocks: {reds_seen}");
    }
}
