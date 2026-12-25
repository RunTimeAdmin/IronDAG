//! Canonical execution order of the DAG (design item D3b-2).
//!
//! Every node holding the same blocks computes the same order, whatever order the
//! blocks arrived in. The construction follows Kaspa's:
//!
//! - A block's selected parent is the parent ranked first by fork choice: most
//!   work, then highest score, then oldest timestamp, then lowest hash.
//! - Its merge set is the blocks in its past that are neither its selected parent
//!   nor in its selected parent's past.
//! - Each merge-set block is blue or red by GHOSTDAG's k-cluster rule (Fork 3,
//!   `kcluster`, k = `KCLUSTER_K`, depth bound `KCLUSTER_DEPTH`). The selected
//!   parent is blue, and a block's colour is fixed by the chain block that merges
//!   it.
//! - Its own work is its difficulty times its stream's weight (`own_work`). Its
//!   work is its selected parent's work, plus the own work of the blue blocks in
//!   its merge set, plus its own (blue work). Its score is the highest parent
//!   score plus one. A block's work is its selected parent's work, the most among
//!   its parents, plus at least 1, so a child always has more work than each of
//!   its parents. `GhostDAG` holds the node's one `CanonicalDag` and answers from
//!   it.
//! - The order of a block is the order of its selected parent, then its merge set,
//!   blue and red together, sorted by score and then hash, then the block itself.
//!   Score rises along every parent edge, so that sort puts parents first. It is
//!   the order the classification takes the merge set in.
//! - The order of the DAG is the order of its best tip, the tip ranked first by the
//!   same fork choice.
//!
//! Extending the best tip only appends to the order. A side block that arrives late
//! joins the merge set of a later block; it never reorders what came before.
//! Parents outside the given blocks (not yet received) are ignored.
//!
//! The node applies state in this order (D3b-3). `AppliedOrder` is the order its
//! state was built in, and `CanonicalDag::transition` says which blocks to undo and
//! apply to reach the best tip's order when blocks arrive, and which of those are
//! red: a red block's transactions apply, but it mints nothing.

use super::kcluster::{KCluster, KCLUSTER_DEPTH, KCLUSTER_K};
use crate::blockchain::Block;
use crate::types::{Hash, StreamType};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

/// Work of one unit of Stream B difficulty, in units of Stream A difficulty
/// (Fork 1). A consensus constant: changing it is a hard fork.
///
/// Difficulty counts expected hashes, and one Stream B hash (Argon2d, 64 MiB) costs
/// far more than one Stream A hash (Blake3). On an honest CPU the ratio is about
/// 110,000: release build, one core of an AMD EPYC 9354P, 2026-12-08, with
/// `examples/pow_ratio.rs` (rounds 2 and 3 on each of two hosts gave 105,000 to
/// 115,000, about 30 ms per Argon2d hash).
///
/// The weight is set from what an attacker pays, not the honest CPU: the energy of
/// one Stream B hash divided by the energy of one Stream A hash, each on the best
/// hardware an attacker can buy today. That is GPUs on both streams, about 0.8 to 5
/// million, rounded to 1,000,000 (N-3). GPUs gain far more on Blake3 than on
/// Argon2d, so the weight is above the CPU ratio, not below it. Check it again if
/// an ASIC appears that can mine Stream A (the ASIC basis is about 0.2 to 1.2
/// billion), if any hardware figure moves the ratio by more than 2x, or when the
/// Stream B parameters change (`docs/STREAM_B_ARGON2D.md`).
pub const STREAM_B_WORK_WEIGHT: u128 = 1_000_000;

/// The work a block adds by itself (Fork 1): its difficulty times its stream's
/// weight, 1 for Stream A and `STREAM_B_WORK_WEIGHT` for Stream B. A difficulty of
/// 0 counts as 1, so work always grows from parent to child.
///
/// Stream C has no proof of work, so its difficulty measures no hashing and earns
/// no weight: a Stream C block counts as 1 whatever it declares. Every accept path
/// refuses Stream C blocks, so none reaches fork choice today.
pub fn own_work(stream: StreamType, difficulty: u64) -> u128 {
    let weight = match stream {
        StreamType::StreamA => 1,
        StreamType::StreamB => STREAM_B_WORK_WEIGHT,
        StreamType::StreamC => return 1,
    };
    u128::from(difficulty.max(1)) * weight
}

/// The parts of a block header the order depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNode {
    pub parents: Vec<Hash>,
    pub stream: StreamType,
    pub difficulty: u64,
    pub timestamp: u64,
    pub hash_version: u8,
}

impl DagNode {
    /// The node for a block, with its hash.
    pub fn of(block: &Block) -> (Hash, DagNode) {
        (
            block.hash,
            DagNode {
                parents: block.header.parent_hashes.clone(),
                stream: block.header.stream_type,
                difficulty: block.header.difficulty,
                timestamp: block.header.timestamp,
                hash_version: block.header.hash_version,
            },
        )
    }

    /// The work this block adds by itself (`own_work`).
    pub fn own_work(&self) -> u128 {
        own_work(self.stream, self.difficulty)
    }

    /// The reward this block earns if it is blue, before the supply cap. `height` is
    /// its number (`BlueData::height`).
    pub fn reward(&self, height: u64) -> u128 {
        crate::mining::block_reward(height, self.stream, self.hash_version)
    }
}

/// Fork-choice rank: a greater key is preferred. Work, score, timestamp (older
/// first), hash (lower first).
pub(crate) type ForkChoiceKey = (u128, u64, Reverse<u64>, Reverse<Hash>);

/// A set of blocks with their work and score, as the merge bounds read it.
/// `CanonicalDag` is one; the trait keeps the walk apart from its storage.
pub(crate) trait WorkSet {
    /// The fork-choice key of a block in the set, `None` for a block outside it.
    fn fork_choice_key(&self, hash: &Hash) -> Option<ForkChoiceKey>;
    /// The header fields of a block in the set.
    fn node(&self, hash: &Hash) -> Option<&DagNode>;
}

/// Those of `hashes` that are in the set, each with its score.
fn scored<'a, S: WorkSet>(
    set: &'a S,
    hashes: &'a [Hash],
) -> impl Iterator<Item = (u64, Hash)> + 'a {
    hashes
        .iter()
        .filter_map(move |h| Some((set.fork_choice_key(h)?.1, *h)))
}

/// The parents of a block in the set.
fn parents_of<'a, S: WorkSet>(set: &'a S, hash: &Hash) -> &'a [Hash] {
    set.node(hash)
        .map(|node| node.parents.as_slice())
        .unwrap_or_default()
}

/// The selected parent's fork-choice key and the merge set of a block with these
/// parents, or the merge bound it breaks. `None` when no parent is in the set.
///
/// Let the selected parent be SP. The merge set is the block's past outside SP
/// and SP's past. The bounds are those of `CanonicalDag::check_merge_bounds`;
/// `u64::MAX` and `usize::MAX` mean no bound. Parents outside the set are ignored.
///
/// Cost: SP's past is walked from the highest score down, only as far as the
/// lowest score asked about, which is at least the depth floor; the merge set
/// walk stops once it passes the limit.
fn merge_set_within<S: WorkSet>(
    set: &S,
    parents: &[Hash],
    max_depth: u64,
    max_merge_set: usize,
) -> Result<Option<(ForkChoiceKey, HashSet<Hash>)>, MergeBoundError> {
    let Some(sp_key) = parents.iter().filter_map(|p| set.fork_choice_key(p)).max() else {
        return Ok(None);
    };
    let (sp_score, Reverse(sp)) = (sp_key.1, sp_key.3);
    let floor = sp_score.saturating_sub(max_depth);

    // SP and its past, found in falling score order on demand.
    let mut sp_past: HashSet<Hash> = HashSet::new();
    let mut seen: HashSet<Hash> = HashSet::from([sp]);
    let mut frontier: BinaryHeap<(u64, Hash)> = BinaryHeap::from([(sp_score, sp)]);
    let mut in_sp_past = |hash: &Hash, score: u64| {
        // Every path from SP down to `hash` runs through higher scores only,
        // so once all scores at least `score` are taken, the answer is known.
        while frontier.peek().is_some_and(|(s, _)| *s >= score) {
            let (_, next) = frontier.pop().expect("peeked");
            sp_past.insert(next);
            for (parent_score, parent) in scored(set, parents_of(set, &next)) {
                if seen.insert(parent) {
                    frontier.push((parent_score, parent));
                }
            }
        }
        sp_past.contains(hash)
    };

    let mut merge_set: HashSet<Hash> = HashSet::new();
    let mut stack: Vec<(Option<Hash>, u64, Hash)> = scored(set, parents)
        .map(|(score, parent)| (None, score, parent))
        .collect();
    while let Some((child, score, hash)) = stack.pop() {
        if score < floor {
            return Err(MergeBoundError::TooDeep {
                child,
                parent: hash,
                max_depth,
            });
        }
        if in_sp_past(&hash, score) || !merge_set.insert(hash) {
            continue;
        }
        if merge_set.len() > max_merge_set {
            return Err(MergeBoundError::TooLarge { max_merge_set });
        }
        stack.extend(
            scored(set, parents_of(set, &hash)).map(|(score, parent)| (Some(hash), score, parent)),
        );
    }
    Ok(Some((sp_key, merge_set)))
}

/// A set of blocks with their colour, blue work and score.
#[derive(Debug, Clone)]
pub struct CanonicalDag {
    /// Every block's header fields and classification, and the tip set.
    cluster: KCluster,
    /// Blocks whose selected chain holds a block with a wrong state root (H-2),
    /// that block included. Fork choice never picks them. Not stored: after a
    /// restart the check fails again when state reaches the block.
    disqualified: HashSet<Hash>,
}

impl Default for CanonicalDag {
    fn default() -> Self {
        Self::empty(KCLUSTER_K, KCLUSTER_DEPTH)
    }
}

impl CanonicalDag {
    /// An empty set classifying with `k` and the depth bound `depth`. Consensus
    /// uses `default`; other values are for tests and measurement.
    pub fn empty(k: usize, depth: u64) -> Self {
        Self {
            cluster: KCluster::new(k, depth),
            disqualified: HashSet::new(),
        }
    }

    /// Build from blocks given in any order.
    pub fn new(nodes: impl IntoIterator<Item = (Hash, DagNode)>) -> Self {
        let mut dag = Self::default();
        dag.extend(nodes);
        dag
    }

    /// Add blocks given in any order, parents first (Kahn's algorithm over parents
    /// inside the given blocks and the set).
    pub fn extend(&mut self, nodes: impl IntoIterator<Item = (Hash, DagNode)>) {
        let pending: HashMap<Hash, DagNode> = nodes.into_iter().collect();
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
        let mut waiting: HashMap<Hash, usize> = HashMap::new();
        for (hash, node) in &pending {
            let mut inside = 0;
            for parent in node.parents.iter().filter(|p| pending.contains_key(*p)) {
                children.entry(*parent).or_default().push(*hash);
                inside += 1;
            }
            waiting.insert(*hash, inside);
        }
        let mut ready: VecDeque<Hash> = waiting
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(h, _)| *h)
            .collect();
        while let Some(hash) = ready.pop_front() {
            self.insert(hash, pending[&hash].clone());
            for child in children.get(&hash).into_iter().flatten() {
                let n = waiting.get_mut(child).expect("child is in the set");
                *n -= 1;
                if *n == 0 {
                    ready.push_back(*child);
                }
            }
        }
    }

    /// Add a block and classify it. Its parents that will ever be in the set must
    /// already be in it: a parent added after its child would not count toward the
    /// child's work or colour.
    pub fn insert(&mut self, hash: Hash, node: DagNode) {
        self.cluster.insert(hash, node);
        if self
            .selected_parent(&hash)
            .is_some_and(|parent| self.disqualified.contains(&parent))
        {
            self.disqualified.insert(hash);
        }
    }

    /// Take a block with a wrong state root out of fork choice (H-2), with every
    /// block whose selected chain runs through it. Each of those has more work
    /// than the block, so it ranks before it: the walk stops at the block.
    pub fn disqualify(&mut self, hash: &Hash) {
        let Some(height) = self.cluster.data(hash).map(|d| d.height) else {
            return;
        };
        let mut found = vec![*hash];
        for candidate in self.ranked() {
            if candidate == *hash {
                break;
            }
            let mut next = Some(candidate);
            while let Some(block) = next {
                if block == *hash || self.disqualified.contains(&block) {
                    found.push(candidate);
                    break;
                }
                if self.cluster.data(&block).is_none_or(|d| d.height <= height) {
                    break;
                }
                next = self.selected_parent(&block);
            }
        }
        self.disqualified.extend(found);
    }

    /// Take `blocks` out of fork choice. The set must hold every block in it that
    /// descends from one of them.
    pub fn disqualify_all(&mut self, blocks: &HashSet<Hash>) {
        self.disqualified.extend(blocks);
    }

    /// Whether fork choice skips the block (`disqualify`).
    pub fn is_disqualified(&self, hash: &Hash) -> bool {
        self.disqualified.contains(hash)
    }

    /// Take a tip back out, for a block that was added and then refused. Returns
    /// false, changing nothing, if the block is not a tip.
    pub fn remove_tip(&mut self, hash: &Hash) -> bool {
        let removed = self.cluster.remove_tip(hash);
        if removed {
            self.disqualified.remove(hash);
        }
        removed
    }

    /// Whether the block is in the set.
    pub fn contains(&self, hash: &Hash) -> bool {
        self.cluster.contains(hash)
    }

    /// Number of blocks in the set.
    pub fn len(&self) -> usize {
        self.cluster.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.cluster.is_empty()
    }

    fn in_set_parents<'a>(&'a self, hash: &Hash) -> impl Iterator<Item = &'a Hash> + 'a {
        self.cluster.parents(hash)
    }

    /// Blue work of a block in this set: its selected parent's, plus the own work
    /// of its blue merge-set blocks, plus its own.
    pub fn work(&self, hash: &Hash) -> Option<u128> {
        self.cluster.data(hash).map(|d| d.blue_work)
    }

    /// What the blue blocks in the order of a block in this set earn together, that
    /// block included, before the supply cap (RWD-5).
    pub fn rewards(&self, hash: &Hash) -> Option<u128> {
        self.cluster.data(hash).map(|d| d.rewards)
    }

    /// The blue work a block with this header would have in this set, which is
    /// what its header must commit (`cumulative_work`). It depends only on the
    /// block's past, so blocks that arrive later do not change it. `insert` gives
    /// the block the same work.
    ///
    /// Cost: one classification. The accept path checks the merge bounds first,
    /// so the merge set holds at most `MERGE_SET_LIMIT` blocks, and each check
    /// reads at most `KCLUSTER_DEPTH` heights below the selected parent.
    pub fn work_for(&self, node: &DagNode) -> u128 {
        self.cluster.classify(node).0.blue_work
    }

    /// Score (longest parent path, counting the block) of a block in this set.
    pub fn score(&self, hash: &Hash) -> Option<u64> {
        self.cluster.data(hash).map(|d| d.height + 1)
    }

    fn key(&self, hash: &Hash) -> ForkChoiceKey {
        (
            self.work(hash).unwrap_or(0),
            self.score(hash).unwrap_or(0),
            Reverse(self.cluster.node(hash).map_or(0, |n| n.timestamp)),
            Reverse(*hash),
        )
    }

    /// The parent ranked first by fork choice. `None` for a block with no parent in
    /// the set (genesis, or the oldest retained blocks).
    pub fn selected_parent(&self, hash: &Hash) -> Option<Hash> {
        self.cluster.data(hash)?.selected_parent
    }

    /// The block of `parents` in the set ranked first by fork choice: the selected
    /// parent a block with these parents gets once inserted. Lets a block's
    /// selected parent be known before the block itself is in the set.
    pub fn best_parent(&self, parents: &[Hash]) -> Option<Hash> {
        parents
            .iter()
            .copied()
            .filter(|p| self.contains(p))
            .max_by_key(|p| self.key(p))
    }

    /// The tip (a block no block in the set names as parent) ranked first by fork
    /// choice. `None` for an empty set.
    /// While some blocks are disqualified (H-2), the best block that is not, which
    /// may be a parent of a disqualified tip.
    pub fn best_tip(&self) -> Option<Hash> {
        if !self.disqualified.is_empty() {
            return self.ranked().find(|h| !self.disqualified.contains(h));
        }
        self.cluster
            .tips()
            .iter()
            .copied()
            .max_by_key(|h| self.key(h))
    }

    /// Up to `max` tips, best first by fork choice. Reads the tip set kept on insert,
    /// so it costs the number of tips, not the number of blocks.
    /// Disqualified blocks (H-2) that no good block has merged count as absent: the
    /// good blocks under them are tips, so the best tip always comes first.
    pub fn ranked_tips(&self, max: usize) -> Vec<Hash> {
        let mut tips = Vec::new();
        let mut open: Vec<Hash> = self.cluster.tips().iter().copied().collect();
        let mut children_left: HashMap<Hash, usize> = HashMap::new();
        while let Some(hash) = open.pop() {
            if !self.disqualified.contains(&hash) {
                tips.push(hash);
                continue;
            }
            for parent in self.in_set_parents(&hash) {
                let left = children_left
                    .entry(*parent)
                    .or_insert_with(|| self.cluster.child_count(parent));
                *left -= 1;
                if *left == 0 {
                    open.push(*parent);
                }
            }
        }
        tips.sort_by_key(|h| Reverse(self.key(h)));
        tips.truncate(max);
        tips
    }

    /// Every block, best first by fork choice. A child has more work than each of
    /// its parents, so all of a block's children rank above it: the walk starts at
    /// the tips and reaches each block through a child, always taking the best block
    /// found so far. Taking the first `n` costs about `n` heap steps.
    pub fn ranked(&self) -> impl Iterator<Item = Hash> + '_ {
        let mut seen: HashSet<Hash> = self.cluster.tips().clone();
        let mut frontier: BinaryHeap<ForkChoiceKey> =
            self.cluster.tips().iter().map(|h| self.key(h)).collect();
        std::iter::from_fn(move || {
            let Reverse(hash) = frontier.pop()?.3;
            for parent in self.in_set_parents(&hash) {
                if seen.insert(*parent) {
                    frontier.push(self.key(parent));
                }
            }
            Some(hash)
        })
    }

    /// Whether a block in the set is blue in the best tip's view: on its selected
    /// chain, or merged as blue by a block on it. A block not yet in the best tip's
    /// past has no colour yet and counts as blue until a chain block merges it.
    ///
    /// Walks the best tip's selected chain down to the block's height, since no
    /// chain block below it can merge it.
    // shortcut: costs the distance from the best tip to the block, so old blocks
    // walk far; add a chain index by height if an RPC or explorer page calls this
    // for many old blocks.
    pub fn is_blue(&self, hash: &Hash) -> bool {
        let Some(height) = self.cluster.data(hash).map(|d| d.height) else {
            return false;
        };
        let mut next = self.best_tip();
        while let Some(chain_block) = next {
            if chain_block == *hash {
                return true;
            }
            let data = self.cluster.data(&chain_block).expect("on the chain");
            if data.height < height {
                break;
            }
            if data.mergeset_reds.contains(hash) {
                return false;
            }
            if data.mergeset_blues.contains(hash) {
                return true;
            }
            next = data.selected_parent;
        }
        true
    }

    /// Number of blue blocks in the best tip's past, counting the tip.
    pub fn blue_count(&self) -> usize {
        self.best_tip()
            .and_then(|tip| self.cluster.data(&tip))
            .map_or(0, |d| d.blue_count as usize)
    }

    /// Number of red blocks in the best tip's past.
    pub fn red_count(&self) -> usize {
        self.best_tip()
            .and_then(|tip| self.cluster.data(&tip))
            .map_or(0, |d| d.red_count as usize)
    }

    /// The blocks of the set, to build it again (`new`).
    pub fn into_nodes(self) -> impl Iterator<Item = (Hash, DagNode)> {
        self.cluster.into_nodes()
    }

    /// Selected parents from `tip` back to a block with none, oldest first.
    pub fn selected_chain(&self, tip: &Hash) -> Vec<Hash> {
        if !self.contains(tip) {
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
    /// after its merge set, the merge set by score then hash. Empty if `tip` is not
    /// in the set.
    pub fn order(&self, tip: &Hash) -> Vec<Hash> {
        let mut order = Vec::new();
        for chain_block in self.selected_chain(tip) {
            order.extend(self.merge_set(&chain_block));
            order.push(chain_block);
        }
        order
    }

    /// The red blocks in the order of `tip`: those its selected chain merged as red.
    pub fn reds(&self, tip: &Hash) -> HashSet<Hash> {
        self.selected_chain(tip)
            .iter()
            .flat_map(|h| {
                self.cluster
                    .data(h)
                    .expect("on the chain")
                    .mergeset_reds
                    .clone()
            })
            .collect()
    }

    /// The merge set of a block in the set, blue and red, by score then hash
    /// (parents first): the blocks of its past outside its selected parent and the
    /// selected parent's past, in the order the classification took them.
    fn merge_set(&self, block: &Hash) -> Vec<Hash> {
        let data = self.cluster.data(block).expect("in the set");
        let mut found: Vec<Hash> = data
            .mergeset_blues
            .iter()
            .skip(1) // the selected parent
            .chain(&data.mergeset_reds)
            .copied()
            .collect();
        found.sort_by_key(|h| (self.score(h), *h));
        found
    }

    /// What to undo and apply so that `applied`, the order state was built in,
    /// becomes the order of the best tip (D3b-3).
    ///
    /// The applied order always ends at the tip it was built for. When the best tip
    /// extends it, nothing is undone and the new blocks are applied. When the best
    /// tip is on another branch, the blocks applied after the last block both
    /// selected chains share are undone, newest first, and the new branch applied.
    /// A switch that would undo more than `max_undo` blocks is refused.
    pub fn transition(
        &self,
        applied: &AppliedOrder,
        max_undo: usize,
    ) -> Result<Transition, TransitionError> {
        match self.best_tip() {
            Some(target) => self.transition_to(target, applied, max_undo),
            None => Ok(Transition::default()),
        }
    }

    /// `transition` to the order of `target`, a block in the set, instead of the
    /// best tip's. `applied` must end at the block it was built for.
    pub fn transition_to(
        &self,
        target: Hash,
        applied: &AppliedOrder,
        max_undo: usize,
    ) -> Result<Transition, TransitionError> {
        let Some(current) = applied.last() else {
            return Ok(Transition {
                undo: Vec::new(),
                apply: self.order(&target),
                red: self.reds(&target),
                chain: self.selected_chain(&target).into_iter().collect(),
            });
        };
        if target == current {
            return Ok(Transition::default());
        }

        // The current tip's selected chain, back as far as undoing is allowed.
        let floor = applied.len().saturating_sub(max_undo.saturating_add(1));
        let mut current_chain: HashSet<Hash> = HashSet::new();
        let mut next = Some(current);
        while let Some(hash) = next {
            match applied.position(&hash) {
                Some(position) if position >= floor => {
                    current_chain.insert(hash);
                    next = self.selected_parent(&hash);
                }
                _ => break,
            }
        }

        // The best tip's selected chain, back to the first block on that chain.
        // An applied block below the floor on the way means the fork is deeper.
        let mut new_chain = Vec::new();
        let mut walk = target;
        let fork = loop {
            if current_chain.contains(&walk) {
                break walk;
            }
            if applied.position(&walk).is_some_and(|p| p < floor) {
                return Err(TransitionError::TooDeep { max_undo });
            }
            new_chain.push(walk);
            walk = self
                .selected_parent(&walk)
                .ok_or(TransitionError::Unrelated)?;
        };

        let fork_position = applied.position(&fork).expect("on the current chain");
        let undo: Vec<Hash> = applied.as_slice()[fork_position + 1..]
            .iter()
            .rev()
            .copied()
            .collect();
        // Each new chain block's merge set is its past outside its selected
        // parent's past, which is everything applied up to the fork and added
        // since, so it is exactly the blocks to apply before it.
        let mut apply = Vec::new();
        let mut red = HashSet::new();
        let chain: HashSet<Hash> = new_chain.iter().copied().collect();
        for chain_block in new_chain.into_iter().rev() {
            apply.extend(self.merge_set(&chain_block));
            apply.push(chain_block);
            red.extend(
                self.cluster
                    .data(&chain_block)
                    .expect("on the chain")
                    .mergeset_reds
                    .iter()
                    .copied(),
            );
        }
        Ok(Transition {
            undo,
            apply,
            red,
            chain,
        })
    }

    /// What to undo and apply so that `applied` becomes the order of the best tip,
    /// for an applied order that may not be the order of any one block: after a
    /// transition stopped part way (an error, or a crash between two blocks), or
    /// at startup. It compares against the whole canonical order, so it costs time
    /// linear in the DAG; `transition` is the normal path. No limit on the undo.
    pub fn resync(&self, applied: &AppliedOrder) -> Transition {
        let Some(tip) = self.best_tip() else {
            return Transition {
                undo: applied.as_slice().iter().rev().copied().collect(),
                ..Transition::default()
            };
        };
        let target = self.order(&tip);
        let tip_chain: HashSet<Hash> = self.selected_chain(&tip).into_iter().collect();
        let mut common = applied
            .as_slice()
            .iter()
            .zip(&target)
            .take_while(|(a, b)| a == b)
            .count();
        // Keep only up to a block of the tip's selected chain, so the applied order
        // left is that block's order: merged blocks' state roots are checked from
        // there (Fork 5).
        while common > 0 && !tip_chain.contains(&target[common - 1]) {
            common -= 1;
        }
        let apply = target[common..].to_vec();
        let applying: HashSet<&Hash> = apply.iter().collect();
        let red = self
            .reds(&tip)
            .into_iter()
            .filter(|h| applying.contains(h))
            .collect();
        let chain = tip_chain
            .into_iter()
            .filter(|h| applying.contains(h))
            .collect();
        Transition {
            undo: applied.as_slice()[common..].iter().rev().copied().collect(),
            apply,
            red,
            chain,
        }
    }

    /// The order state follows: the order of the best tip. Blocks outside its past
    /// (on other tips) are not in it yet; a later block that merges them adds them.
    pub fn canonical_order(&self) -> Vec<Hash> {
        self.best_tip()
            .map(|tip| self.order(&tip))
            .unwrap_or_default()
    }

    /// Check the merge bounds (D3c) for a new block with these parents, before it
    /// is inserted.
    ///
    /// Let the selected parent be SP. The merge set is the block's past outside SP
    /// and SP's past. The block's parents, and the parents of every block in its
    /// merge set, must have a score at least `score(SP) - max_depth`, and the merge
    /// set may hold at most `max_merge_set` blocks. So a branch that forked off
    /// before that depth cannot be merged, and one block cannot make every node
    /// apply an unbounded number of blocks. Parents outside the set are ignored.
    ///
    /// The walk is the one the work rule uses (`merge_set_within`, which gives its
    /// cost), so the merge set checked here is the merge set whose work is counted.
    pub fn check_merge_bounds(
        &self,
        parents: &[Hash],
        max_depth: u64,
        max_merge_set: usize,
    ) -> Result<(), MergeBoundError> {
        merge_set_within(self, parents, max_depth, max_merge_set).map(|_| ())
    }

    /// The candidates a new block can name as parents under the merge bounds: the
    /// one ranked first by fork choice, then each other in rank order if the bounds
    /// still hold with it. Candidates outside the set are left out.
    pub fn mergeable_parents(
        &self,
        candidates: &[Hash],
        max_depth: u64,
        max_merge_set: usize,
    ) -> Vec<Hash> {
        let mut ranked: Vec<Hash> = candidates
            .iter()
            .copied()
            .filter(|c| self.contains(c))
            .collect();
        ranked.sort_by_key(|c| Reverse(self.key(c)));
        ranked.dedup();
        let mut parents: Vec<Hash> = Vec::new();
        for candidate in ranked {
            parents.push(candidate);
            if self
                .check_merge_bounds(&parents, max_depth, max_merge_set)
                .is_err()
            {
                parents.pop();
            }
        }
        parents
    }
}

impl WorkSet for CanonicalDag {
    fn fork_choice_key(&self, hash: &Hash) -> Option<ForkChoiceKey> {
        self.contains(hash).then(|| self.key(hash))
    }

    fn node(&self, hash: &Hash) -> Option<&DagNode> {
        self.cluster.node(hash)
    }
}

/// The blocks whose state is applied, in the order they were applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedOrder {
    blocks: Vec<Hash>,
    position: HashMap<Hash, usize>,
}

impl AppliedOrder {
    pub fn new(blocks: impl IntoIterator<Item = Hash>) -> Self {
        let mut order = Self::default();
        for hash in blocks {
            order.push(hash);
        }
        order
    }

    /// Record a block as applied after the others.
    pub fn push(&mut self, hash: Hash) {
        self.position.insert(hash, self.blocks.len());
        self.blocks.push(hash);
    }

    /// Remove the most recently applied block.
    pub fn pop(&mut self) -> Option<Hash> {
        let hash = self.blocks.pop()?;
        self.position.remove(&hash);
        Some(hash)
    }

    pub fn last(&self) -> Option<Hash> {
        self.blocks.last().copied()
    }

    pub fn position(&self, hash: &Hash) -> Option<usize> {
        self.position.get(hash).copied()
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.position.contains_key(hash)
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn as_slice(&self) -> &[Hash] {
        &self.blocks
    }
}

/// How to move applied state to the order of the best tip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Transition {
    /// Blocks to undo, newest first.
    pub undo: Vec<Hash>,
    /// Blocks to apply after the undo, in order.
    pub apply: Vec<Hash>,
    /// The blocks of `apply` that are red: their transactions apply, but they
    /// mint nothing (Fork 3).
    pub red: HashSet<Hash>,
    /// The blocks of `apply` on the best tip's selected chain. Their headers' state
    /// roots are checked as state reaches them (H-2). A merged block's state root
    /// is about its own selected parent, which may be off this chain; from Fork 5
    /// the chain checks those too, and a wrong one mints nothing.
    pub chain: HashSet<Hash>,
}

impl Transition {
    pub fn is_empty(&self) -> bool {
        self.undo.is_empty() && self.apply.is_empty()
    }
}

/// Why the best tip cannot be reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    /// The switch would undo more than `max_undo` applied blocks.
    TooDeep { max_undo: usize },
    /// The best tip's selected chain shares no block with the applied order.
    Unrelated,
}

impl std::fmt::Display for TransitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransitionError::TooDeep { max_undo } => write!(
                f,
                "switching to the best tip would undo more than {} blocks",
                max_undo
            ),
            TransitionError::Unrelated => {
                write!(f, "the best tip shares no block with the applied order")
            }
        }
    }
}

/// Why a block breaks the merge bounds (D3c).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeBoundError {
    /// `parent`, a parent of the block (`child` is `None`) or of a block in its
    /// merge set (`child`), is more than `max_depth` below the selected parent.
    TooDeep {
        child: Option<Hash>,
        parent: Hash,
        max_depth: u64,
    },
    /// The merge set holds more than `max_merge_set` blocks.
    TooLarge { max_merge_set: usize },
}

impl std::fmt::Display for MergeBoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MergeBoundError::TooDeep {
                child: None,
                parent,
                max_depth,
            } => write!(
                f,
                "parent {} is more than {} below the selected parent",
                parent, max_depth
            ),
            MergeBoundError::TooDeep {
                child: Some(child),
                parent,
                max_depth,
            } => write!(
                f,
                "merged block {} has parent {}, more than {} below the selected parent",
                child, parent, max_depth
            ),
            MergeBoundError::TooLarge { max_merge_set } => {
                write!(f, "merge set holds more than {} blocks", max_merge_set)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::BlockHeader;
    use crate::consensus::{kcluster, GhostDAG};
    use crate::types::StreamType;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};

    const T0: u64 = 1_800_000_000;

    fn stream_block(
        stream: StreamType,
        parents: Vec<Hash>,
        number: u64,
        difficulty: u64,
        timestamp: u64,
    ) -> Block {
        let mut header = BlockHeader::new(parents, number, stream, difficulty, 1_000_000_000);
        header.timestamp = timestamp;
        Block::new(header, vec![])
    }

    /// A Stream A block.
    fn block(parents: Vec<Hash>, number: u64, difficulty: u64, timestamp: u64) -> Block {
        stream_block(StreamType::StreamA, parents, number, difficulty, timestamp)
    }

    fn dag_of(blocks: &[Block]) -> CanonicalDag {
        CanonicalDag::new(blocks.iter().map(DagNode::of))
    }

    /// A random DAG in creation order: each block names one to three of the six
    /// newest blocks as parents, like miners building on several tips. About half
    /// the blocks are Stream B. Stream A difficulties are scaled by the Stream B
    /// weight, so the two streams' own work has the same range and either can
    /// decide a comparison, or tie.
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
            blocks.push(if rng.gen_bool(0.5) {
                let scaled = difficulty * STREAM_B_WORK_WEIGHT as u64;
                block(parents, number, scaled, timestamp)
            } else {
                stream_block(StreamType::StreamB, parents, number, difficulty, timestamp)
            });
        }
        blocks
    }

    /// The block and everything in its past, by following parents.
    fn past_and_self(by_hash: &HashMap<Hash, &Block>, tip: Hash) -> HashSet<Hash> {
        let mut past = HashSet::new();
        let mut stack = vec![tip];
        while let Some(h) = stack.pop() {
            if past.insert(h) {
                stack.extend(by_hash[&h].header.parent_hashes.iter().copied());
            }
        }
        past
    }

    fn tips(dag: &CanonicalDag, blocks: &[Block]) -> Vec<Hash> {
        blocks
            .iter()
            .map(|b| b.hash)
            .filter(|h| dag.cluster.tips().contains(h))
            .collect()
    }

    /// The blocks in a random order in which each block comes after its parents,
    /// as a node receives them (it holds a block back until its parents are in).
    fn random_arrival<'a>(blocks: &'a [Block], rng: &mut StdRng) -> Vec<&'a Block> {
        let mut arrived: HashSet<Hash> = HashSet::new();
        let mut pending: Vec<&Block> = blocks.iter().collect();
        let mut arrival = Vec::new();
        while !pending.is_empty() {
            let ready: Vec<usize> = (0..pending.len())
                .filter(|i| {
                    pending[*i]
                        .header
                        .parent_hashes
                        .iter()
                        .all(|p| arrived.contains(p))
                })
                .collect();
            let next = pending.remove(*ready.choose(rng).expect("a DAG always has one ready"));
            arrived.insert(next.hash);
            arrival.push(next);
        }
        arrival
    }

    /// Follow a transition the way a node does.
    fn follow(applied: &mut AppliedOrder, transition: &Transition) {
        for hash in &transition.undo {
            assert_eq!(applied.pop(), Some(*hash), "undo must be newest first");
        }
        for hash in &transition.apply {
            assert!(!applied.contains(hash), "applied twice");
            applied.push(*hash);
        }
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
                let past = past_and_self(&by_hash, tip);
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

    /// D3b-3: a node that follows the transition after every arrival holds exactly
    /// the canonical order, whatever order the blocks arrived in, including when
    /// the best tip moves to another branch.
    #[test]
    fn following_transitions_reaches_the_canonical_order() {
        let mut switches = 0;
        for seed in 0..30 {
            let blocks = random_dag(seed, 40);
            let mut rng = StdRng::seed_from_u64(seed + 3_000);
            let mut dag = CanonicalDag::default();
            let mut applied = AppliedOrder::default();
            for block in random_arrival(&blocks, &mut rng) {
                let (hash, node) = DagNode::of(block);
                dag.insert(hash, node);
                let transition = dag.transition(&applied, usize::MAX).unwrap();
                switches += usize::from(!transition.undo.is_empty());
                follow(&mut applied, &transition);
                assert_eq!(
                    applied.as_slice(),
                    &dag.canonical_order()[..],
                    "seed {seed}"
                );
            }
            // Built in one go from the same blocks: the same order.
            assert_eq!(applied.as_slice(), &dag_of(&blocks).canonical_order()[..]);
        }
        // The random arrivals did make the best tip change branch.
        assert!(switches > 0);
    }

    /// Fork 3: each applied block carries the colour the chain block merging it
    /// gave it. With a small k, random DAGs in random arrival order make red blocks
    /// and switches that recolour them; following the transitions ends with the
    /// colours of a DAG built in one go, and `resync` gives the same.
    #[test]
    fn transitions_carry_each_blocks_colour() {
        let (mut reds, mut recoloured) = (0, 0);
        for seed in 0..40 {
            let blocks = random_dag(seed, 50);
            let mut rng = StdRng::seed_from_u64(seed + 7_000);
            let mut dag = CanonicalDag::empty(1, kcluster::UNBOUNDED_DEPTH);
            let mut applied = AppliedOrder::default();
            let mut colour: HashMap<Hash, bool> = HashMap::new();
            for block in random_arrival(&blocks, &mut rng) {
                let (hash, node) = DagNode::of(block);
                dag.insert(hash, node);
                let transition = dag.transition(&applied, usize::MAX).unwrap();
                assert!(transition.red.iter().all(|h| transition.apply.contains(h)));
                follow(&mut applied, &transition);
                for h in &transition.apply {
                    let blue = !transition.red.contains(h);
                    if colour.insert(*h, blue).is_some_and(|before| before != blue) {
                        recoloured += 1;
                    }
                }
            }
            let mut fresh = CanonicalDag::empty(1, kcluster::UNBOUNDED_DEPTH);
            fresh.extend(blocks.iter().map(DagNode::of));
            let tip = fresh.best_tip().unwrap();
            let expected = fresh.reds(&tip);
            for h in applied.as_slice() {
                assert_eq!(colour[h], !expected.contains(h), "seed {seed}");
                assert_eq!(dag.is_blue(h), !expected.contains(h), "seed {seed}");
            }
            assert_eq!(fresh.red_count(), expected.len());
            assert_eq!(
                fresh.resync(&AppliedOrder::default()).red,
                expected,
                "seed {seed}"
            );
            reds += expected.len();
        }
        assert!(reds > 20 && recoloured > 0, "{reds} {recoloured}");
    }

    /// Fork 3: k + 2 parallel blocks under the consensus k make one red, which the
    /// merging block's work leaves out and its transition marks.
    #[test]
    fn k_plus_two_parallel_blocks_make_one_red_at_consensus_k() {
        let k = kcluster::KCLUSTER_K as u64;
        let g = block(vec![], 0, 1, T0);
        let parallel: Vec<Block> = (0..k + 2)
            .map(|i| block(vec![g.hash], 1, 1, T0 + 1 + i))
            .collect();
        let mut dag = CanonicalDag::default();
        let mut applied = AppliedOrder::default();
        for b in std::iter::once(&g).chain(&parallel) {
            let (h, n) = DagNode::of(b);
            dag.insert(h, n);
            let transition = dag.transition(&applied, 0).unwrap();
            follow(&mut applied, &transition);
        }
        let merge = block(parallel.iter().map(|b| b.hash).collect(), 2, 1, T0 + 100);
        let (h, n) = DagNode::of(&merge);
        assert_eq!(
            dag.work_for(&n),
            1 + (k + 1) as u128 + 1,
            "one red left out"
        );
        dag.insert(h, n);
        let transition = dag.transition(&applied, usize::MAX).unwrap();
        assert_eq!(transition.red.len(), 1);
        assert_eq!((dag.blue_count(), dag.red_count()), (k as usize + 3, 1));
        let red = *transition.red.iter().next().unwrap();
        assert!(!dag.is_blue(&red));
        assert!(dag.is_blue(&merge.hash) && dag.is_blue(&g.hash));
    }

    /// A transition that stops part way leaves an applied order that is not the
    /// order of any block. `resync` brings it back to the canonical order, from
    /// which `transition` works again.
    #[test]
    fn resync_repairs_a_transition_stopped_part_way() {
        let mut repairs = 0;
        for seed in 0..30 {
            let blocks = random_dag(seed, 40);
            let mut rng = StdRng::seed_from_u64(seed + 4_000);
            let mut dag = CanonicalDag::default();
            let mut applied = AppliedOrder::default();
            let mut broken = false;
            for block in random_arrival(&blocks, &mut rng) {
                let (hash, node) = DagNode::of(block);
                dag.insert(hash, node);
                let transition = if broken {
                    repairs += 1;
                    let transition = dag.resync(&applied);
                    // What it keeps is the order of a block, where Fork 5 checks start.
                    let kept = &applied.as_slice()[..applied.len() - transition.undo.len()];
                    if let Some(last) = kept.last() {
                        assert_eq!(dag.order(last), kept, "seed {seed}");
                    }
                    transition
                } else {
                    dag.transition(&applied, usize::MAX).unwrap()
                };
                // Stop after a random number of steps a quarter of the time.
                let steps = transition.undo.len() + transition.apply.len();
                let done = if steps > 1 && rng.gen_bool(0.25) {
                    rng.gen_range(1..steps)
                } else {
                    steps
                };
                for hash in transition.undo.iter().take(done) {
                    assert_eq!(applied.pop(), Some(*hash));
                }
                for hash in transition
                    .apply
                    .iter()
                    .take(done.saturating_sub(transition.undo.len()))
                {
                    applied.push(*hash);
                }
                broken = done < steps;
                if !broken {
                    assert_eq!(
                        applied.as_slice(),
                        &dag.canonical_order()[..],
                        "seed {seed}"
                    );
                }
            }
            if broken {
                let repair = dag.resync(&applied);
                follow(&mut applied, &repair);
            }
            assert_eq!(
                applied.as_slice(),
                &dag.canonical_order()[..],
                "seed {seed}"
            );
        }
        assert!(repairs > 0);
    }

    #[test]
    fn ranked_tips_match_a_full_scan() {
        // Every block no other block names as a parent, best first by fork choice.
        fn scan(dag: &CanonicalDag, blocks: &[Block], max: usize) -> Vec<Hash> {
            let named: HashSet<Hash> = blocks
                .iter()
                .filter(|b| dag.contains(&b.hash))
                .flat_map(|b| b.header.parent_hashes.iter().copied())
                .collect();
            let mut tips: Vec<Hash> = blocks
                .iter()
                .map(|b| b.hash)
                .filter(|h| dag.contains(h) && !named.contains(h))
                .collect();
            tips.sort_by_key(|h| Reverse(dag.key(h)));
            tips.truncate(max);
            tips
        }
        for seed in 0..20 {
            let blocks = random_dag(seed, 60);
            let mut dag = dag_of(&blocks);
            for max in [1, 4, usize::MAX] {
                assert_eq!(
                    dag.ranked_tips(max),
                    scan(&dag, &blocks, max),
                    "seed {seed}"
                );
            }
            // Taking tips back out, as a refused block is, exposes their parents.
            for _ in 0..5 {
                let tip = dag.ranked_tips(1)[0];
                assert!(dag.remove_tip(&tip));
                assert_eq!(
                    dag.ranked_tips(usize::MAX),
                    scan(&dag, &blocks, usize::MAX),
                    "seed {seed}"
                );
            }
        }
        assert!(CanonicalDag::default().ranked_tips(4).is_empty());
    }

    #[test]
    fn ranked_tips_leave_out_only_what_is_disqualified() {
        // The blocks that are not disqualified and not in the past of another such
        // block, best first by fork choice.
        fn scan(dag: &CanonicalDag, blocks: &[Block]) -> Vec<Hash> {
            let good: Vec<Hash> = blocks
                .iter()
                .map(|b| b.hash)
                .filter(|h| !dag.is_disqualified(h))
                .collect();
            let past: HashSet<Hash> = good
                .iter()
                .flat_map(|g| dag.order(g).into_iter().filter(move |h| h != g))
                .collect();
            let mut tips: Vec<Hash> = good.into_iter().filter(|h| !past.contains(h)).collect();
            tips.sort_by_key(|h| Reverse(dag.key(h)));
            tips
        }
        let mut exposed = 0;
        for seed in 0..40 {
            let blocks = random_dag(seed, 60);
            let mut dag = dag_of(&blocks);
            let mut rng = StdRng::seed_from_u64(seed + 9_000);
            for _ in 0..4 {
                let bad = blocks[rng.gen_range(1..blocks.len())].hash;
                dag.disqualify(&bad);
                let tips = dag.ranked_tips(usize::MAX);
                assert_eq!(tips, scan(&dag, &blocks), "seed {seed}");
                assert_eq!(tips.first().copied(), dag.best_tip(), "seed {seed}");
                assert_eq!(dag.ranked_tips(1), tips[..1], "seed {seed}");
                exposed += tips
                    .iter()
                    .filter(|h| !dag.cluster.tips().contains(h))
                    .count();
            }
        }
        assert!(exposed > 0);
    }

    #[test]
    fn side_block_changes_nothing_and_a_heavier_branch_switches() {
        let g = block(vec![], 0, 1, T0);
        let a1 = block(vec![g.hash], 1, 10, T0 + 1);
        let a2 = block(vec![a1.hash], 2, 10, T0 + 2);
        let mut dag = CanonicalDag::default();
        let mut applied = AppliedOrder::default();
        for b in [&g, &a1, &a2] {
            let (h, n) = DagNode::of(b);
            dag.insert(h, n);
            let transition = dag.transition(&applied, 10).unwrap();
            follow(&mut applied, &transition);
        }
        assert_eq!(applied.as_slice(), &[g.hash, a1.hash, a2.hash]);

        // A lighter side block: the best tip stays, nothing to do.
        let side = block(vec![g.hash], 1, 5, T0 + 1);
        let (h, n) = DagNode::of(&side);
        dag.insert(h, n);
        assert!(dag.transition(&applied, 10).unwrap().is_empty());

        // A heavier block on the side block: undo a2 and a1, apply the side branch.
        let b2 = block(vec![side.hash], 2, 100, T0 + 3);
        let (h, n) = DagNode::of(&b2);
        dag.insert(h, n);
        let transition = dag.transition(&applied, 10).unwrap();
        assert_eq!(transition.undo, vec![a2.hash, a1.hash]);
        assert_eq!(transition.apply, vec![side.hash, b2.hash]);

        // Undoing two blocks is within a limit of two and more than a limit of one.
        assert_eq!(dag.transition(&applied, 2), Ok(transition.clone()));
        assert_eq!(
            dag.transition(&applied, 1),
            Err(TransitionError::TooDeep { max_undo: 1 })
        );
        // Refusing the block takes it out again.
        assert!(dag.remove_tip(&b2.hash));
        assert!(!dag.remove_tip(&a1.hash));
        assert!(dag.transition(&applied, 1).unwrap().is_empty());
        assert_eq!(dag.best_tip(), Some(a2.hash));
        assert!(dag.cluster.tips().contains(&side.hash));
    }

    /// A block that merges the losing branch keeps the applied order and appends.
    #[test]
    fn merging_the_side_branch_appends_it() {
        let g = block(vec![], 0, 1, T0);
        let a1 = block(vec![g.hash], 1, 10, T0 + 1);
        let side = block(vec![g.hash], 1, 5, T0 + 1);
        let mut dag = CanonicalDag::new([&g, &a1, &side].map(DagNode::of));
        let mut applied = AppliedOrder::new([g.hash, a1.hash]);
        assert!(dag.transition(&applied, 10).unwrap().is_empty());
        let merge = block(vec![a1.hash, side.hash], 2, 10, T0 + 2);
        let (h, n) = DagNode::of(&merge);
        dag.insert(h, n);
        let transition = dag.transition(&applied, 0).unwrap();
        assert!(transition.undo.is_empty());
        assert_eq!(transition.apply, vec![side.hash, merge.hash]);
        follow(&mut applied, &transition);
        assert_eq!(applied.as_slice(), &dag.canonical_order()[..]);
    }

    /// The order ranks blocks the way GhostDAG's fork choice does (D8, Fork 1): the
    /// same work, score and best tip on random DAGs with both streams and blocks
    /// that merge, whether GhostDAG got the blocks in creation order or another.
    #[test]
    fn work_and_best_tip_match_ghostdag() {
        let (mut stream_b, mut merges) = (0, 0);
        for seed in 0..20 {
            let blocks = random_dag(seed, 60);
            let dag = dag_of(&blocks);
            let mut rng = StdRng::seed_from_u64(seed + 5_000);
            let creation: Vec<&Block> = blocks.iter().collect();
            for arrival in [creation, random_arrival(&blocks, &mut rng)] {
                let mut ghostdag = GhostDAG::new();
                for b in arrival {
                    ghostdag.add_block(b).unwrap();
                }
                for b in &blocks {
                    assert_eq!(
                        ghostdag.get_blue_work(&b.hash),
                        dag.work(&b.hash),
                        "seed {seed}"
                    );
                    assert_eq!(ghostdag.get_blue_score(&b.hash), dag.score(&b.hash));
                }
                assert_eq!(
                    ghostdag.get_tips().first().copied(),
                    dag.best_tip(),
                    "seed {seed}"
                );
                // The miner's tips come from the tip set; they must be GhostDAG's.
                assert_eq!(
                    dag.ranked_tips(ghostdag.max_parents()),
                    ghostdag.get_tips(),
                    "seed {seed}"
                );
            }
            for b in &blocks {
                stream_b += usize::from(b.header.stream_type == StreamType::StreamB);
                merges += usize::from(b.header.parent_hashes.len() > 1);
            }
        }
        // The DAGs did hold both streams and merging blocks.
        assert!(stream_b > 200 && merges > 200, "{stream_b} {merges}");
    }

    /// D-4: a parent that arrives after its child keeps the child in its children
    /// index, in memory and with a database, and the late parent's work still counts
    /// toward the child. Adding the parent used to reset its children to none.
    #[test]
    fn late_parent_keeps_its_children() {
        let g = block(vec![], 0, 1, T0);
        let p = block(vec![g.hash], 1, 1, T0 + 1);
        let c = block(vec![p.hash], 2, 1, T0 + 2);
        let dag = dag_of(&[g.clone(), p.clone(), c.clone()]);

        let dir = tempfile::tempdir().unwrap();
        let database =
            std::sync::Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
        for (name, mut ghostdag) in [
            ("in memory", GhostDAG::new()),
            ("with database", GhostDAG::with_database(database)),
        ] {
            for b in [&g, &c, &p] {
                ghostdag.add_block(b).unwrap();
            }
            assert_eq!(
                ghostdag.storage.get_children(&p.hash).unwrap(),
                vec![c.hash],
                "{name}"
            );
            assert_eq!(
                ghostdag.storage.get_children(&g.hash).unwrap(),
                vec![p.hash],
                "{name}"
            );
            assert!(
                ghostdag.storage.get_children(&c.hash).unwrap().is_empty(),
                "{name}"
            );
            for b in [&g, &p, &c] {
                assert_eq!(ghostdag.get_blue_work(&b.hash), dag.work(&b.hash), "{name}");
            }
        }
    }

    /// A GhostDAG rebuild scores blocks parents first, so a child's score exceeds
    /// each parent's and work still matches the canonical order's. The work rule's
    /// walk (`merge_set_within`) relies on that. Both rebuilds are checked: from
    /// genesis by children (`rebuild_from_scratch`, also the stale-checkpoint
    /// path), and from stored blocks at startup.
    #[test]
    fn ghostdag_rebuild_scores_parents_first() {
        fn rebuilt_matches(blocks: &[Block], context: &str) {
            let mut ghostdag = GhostDAG::new();
            for b in blocks {
                ghostdag.add_block(b).unwrap();
            }
            ghostdag.rebuild_from_scratch().unwrap();
            matches_canonical(&ghostdag, blocks, context);

            // Fewer blocks than a checkpoint needs: a second GhostDAG on the same
            // database rebuilds from the stored blocks.
            let dir = tempfile::tempdir().unwrap();
            let database =
                std::sync::Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
            let mut first = GhostDAG::with_database(database.clone());
            for b in blocks {
                first.add_block(b).unwrap();
            }
            drop(first);
            let reopened = GhostDAG::with_database(database);
            matches_canonical(&reopened, blocks, context);
        }

        fn matches_canonical(ghostdag: &GhostDAG, blocks: &[Block], context: &str) {
            let dag = dag_of(blocks);
            for b in blocks {
                let score = ghostdag.get_blue_score(&b.hash);
                for p in &b.header.parent_hashes {
                    assert!(score > ghostdag.get_blue_score(p), "{context}");
                }
                assert_eq!(score, dag.score(&b.hash), "{context}");
                assert_eq!(
                    ghostdag.get_blue_work(&b.hash),
                    dag.work(&b.hash),
                    "{context}"
                );
            }
            assert_eq!(
                ghostdag.get_tips().first().copied(),
                dag.best_tip(),
                "{context}"
            );
        }

        // A walk from genesis by children reaches `m` before its parent `b`. If it
        // scored `m` then, below `b`, the work rule would not find `b` in the past
        // of `c` and would count `b` twice for `n`, which names `c` and `b`.
        let g = block(vec![], 0, 1, T0);
        let a = block(vec![g.hash], 1, 5, T0 + 1);
        let b = block(vec![a.hash], 2, 7, T0 + 2);
        let m = stream_block(StreamType::StreamB, vec![g.hash, b.hash], 3, 2, T0 + 3);
        let c = block(vec![m.hash], 4, 5, T0 + 4);
        let n = block(vec![c.hash, b.hash], 5, 5, T0 + 5);
        rebuilt_matches(&[g, a, b, m, c, n], "walk order differs from parents first");

        for seed in 0..20 {
            rebuilt_matches(&random_dag(seed, 60), &format!("seed {seed}"));
        }
    }

    /// One DAG (2.1b): GhostDAG answers from the DAG it holds by the rules its own
    /// blue set used to follow. Every block is blue; the ordering is every block
    /// sorted by fork choice (work, score, older timestamp, lower hash); the
    /// finalized block has 100 blocks ranked above it; the tips are the blocks no
    /// block names as parent, best first, up to `max_parents`. The reference here
    /// sorts and scans the whole DAG. The DAGs are longer than the 200 blocks
    /// GhostDAG used to keep, and blocks arrive parents first or children first.
    #[test]
    fn ghostdag_answers_from_the_dag_by_its_old_rules() {
        for seed in 0..6 {
            let blocks = random_dag(seed, 260);
            let dag = dag_of(&blocks);
            let key = |h: &Hash| {
                (
                    dag.work(h).unwrap(),
                    dag.score(h).unwrap(),
                    Reverse(dag.cluster.node(h).unwrap().timestamp),
                    Reverse(*h),
                )
            };
            let mut sorted: Vec<Hash> = blocks.iter().map(|b| b.hash).collect();
            sorted.sort_by_key(|h| Reverse(key(h)));
            let named: HashSet<Hash> = blocks
                .iter()
                .flat_map(|b| b.header.parent_hashes.iter().copied())
                .collect();
            let mut tips: Vec<Hash> = sorted
                .iter()
                .copied()
                .filter(|h| !named.contains(h))
                .collect();

            let mut rng = StdRng::seed_from_u64(seed + 9_000);
            let children_first: Vec<&Block> = blocks.iter().rev().collect();
            for arrival in [random_arrival(&blocks, &mut rng), children_first] {
                let mut ghostdag = GhostDAG::new();
                for b in arrival {
                    ghostdag.add_block(b).unwrap();
                }
                for b in &blocks {
                    assert_eq!(
                        ghostdag.is_blue(&b.hash),
                        dag.is_blue(&b.hash),
                        "seed {seed}"
                    );
                    assert_eq!(ghostdag.get_blue_work(&b.hash), dag.work(&b.hash));
                    assert_eq!(ghostdag.get_blue_score(&b.hash), dag.score(&b.hash));
                }
                let stats = ghostdag.get_stats();
                assert_eq!(
                    (stats.blue_blocks, stats.red_blocks),
                    (dag.blue_count(), dag.red_count()),
                    "seed {seed}"
                );

                let ordered: Vec<Hash> = ghostdag
                    .get_ordered_blocks()
                    .unwrap()
                    .iter()
                    .map(|b| b.hash)
                    .collect();
                assert_eq!(ordered, sorted, "seed {seed}");
                tips.truncate(ghostdag.max_parents());
                assert_eq!(ghostdag.get_tips(), tips, "seed {seed}");
            }
        }
    }

    /// With k unbounded every block is blue, so a block's blue work is the total
    /// own work of the block and its whole past (Fork 1's rule), each block counted
    /// once however many paths lead to it.
    #[test]
    fn work_is_the_total_work_of_the_block_and_its_past() {
        for seed in 0..20 {
            let blocks = random_dag(seed, 40);
            let by_hash: HashMap<Hash, &Block> = blocks.iter().map(|b| (b.hash, b)).collect();
            let mut dag = CanonicalDag::empty(kcluster::UNBOUNDED, kcluster::UNBOUNDED_DEPTH);
            dag.extend(blocks.iter().map(DagNode::of));
            for b in &blocks {
                let total: u128 = past_and_self(&by_hash, b.hash)
                    .iter()
                    .map(|h| DagNode::of(by_hash[h]).1.own_work())
                    .sum();
                assert_eq!(dag.work(&b.hash), Some(total), "seed {seed}");
                // More work than each parent, which the merge set sort relies on.
                for p in &b.header.parent_hashes {
                    assert!(dag.work(&b.hash) > dag.work(p), "seed {seed}");
                }
            }
        }
    }

    /// RWD-5: a block's reward total is that of its order's blocks without the red
    /// ones, each once. With a small k some are red.
    #[test]
    fn rewards_are_those_of_the_blue_blocks_in_the_order() {
        let mut reds_seen = 0;
        for seed in 0..20 {
            let blocks = random_dag(seed, 40);
            let mut dag = CanonicalDag::empty(1, kcluster::UNBOUNDED_DEPTH);
            dag.extend(blocks.iter().map(DagNode::of));
            for b in &blocks {
                let reds = dag.reds(&b.hash);
                reds_seen += reds.len();
                let total: u128 = dag
                    .order(&b.hash)
                    .iter()
                    .filter(|h| !reds.contains(h))
                    .map(|h| dag.node(h).unwrap().reward(dag.score(h).unwrap() - 1))
                    .sum();
                assert_eq!(dag.rewards(&b.hash), Some(total), "seed {seed}");
            }
        }
        assert!(reds_seen > 0);
    }

    /// Fork 1: Stream B difficulty counts `STREAM_B_WORK_WEIGHT` times, Stream A
    /// difficulty once.
    #[test]
    fn stream_b_difficulty_counts_a_million_times() {
        assert_eq!(STREAM_B_WORK_WEIGHT, 1_000_000);
        let g = block(vec![], 0, 1, T0);
        let a = block(vec![g.hash], 1, 7, T0 + 1);
        let b = stream_block(StreamType::StreamB, vec![g.hash], 1, 7, T0 + 1);
        let dag = dag_of(&[g.clone(), a.clone(), b.clone()]);
        assert_eq!(dag.work(&a.hash), Some(1 + 7));
        assert_eq!(dag.work(&b.hash), Some(1 + 7 * 1_000_000));
        assert_eq!(dag.best_tip(), Some(b.hash));

        assert_eq!(own_work(StreamType::StreamA, 512), 512);
        assert_eq!(own_work(StreamType::StreamB, 32), 32 * 1_000_000);
        // A difficulty of 0 counts as 1.
        assert_eq!(own_work(StreamType::StreamA, 0), 1);
        assert_eq!(own_work(StreamType::StreamB, 0), 1_000_000);
        assert_eq!(
            own_work(StreamType::StreamB, u64::MAX),
            u128::from(u64::MAX) * 1_000_000
        );
        // Stream C has no proof of work: the minimum, whatever it declares.
        assert_eq!(own_work(StreamType::StreamC, 0), 1);
        assert_eq!(own_work(StreamType::StreamC, u64::MAX), 1);
    }

    /// Fork 1: a merged side block's own work is counted once, also when several
    /// paths lead to it.
    #[test]
    fn merged_side_block_is_counted_once() {
        let g = block(vec![], 0, 1, T0);
        let main = block(vec![g.hash], 1, 10_000_000, T0 + 1);
        let side = stream_block(StreamType::StreamB, vec![g.hash], 1, 3, T0 + 1);
        // Two blocks merge the side block, and one block merges those two.
        let m1 = block(vec![main.hash, side.hash], 2, 10, T0 + 2);
        let m2 = block(vec![main.hash, side.hash], 2, 20, T0 + 3);
        let top = block(vec![m1.hash, m2.hash], 3, 5, T0 + 4);
        let dag = dag_of(&[
            g.clone(),
            main.clone(),
            side.clone(),
            m1.clone(),
            m2.clone(),
            top.clone(),
        ]);
        let side_work = 3 * 1_000_000;
        assert_eq!(dag.work(&main.hash), Some(1 + 10_000_000));
        assert_eq!(dag.work(&side.hash), Some(1 + side_work));
        assert_eq!(dag.selected_parent(&m1.hash), Some(main.hash));
        assert_eq!(dag.work(&m1.hash), Some(1 + 10_000_000 + side_work + 10));
        assert_eq!(dag.work(&m2.hash), Some(1 + 10_000_000 + side_work + 20));
        // m2 is the selected parent; m1 is the merge set. The side block reaches
        // `top` through both and still counts once.
        assert_eq!(dag.selected_parent(&top.hash), Some(m2.hash));
        assert_eq!(
            dag.work(&top.hash),
            Some(1 + 10_000_000 + side_work + 10 + 20 + 5)
        );
    }

    /// D3c review, section 8. A Stream A block mined on a stale template names
    /// only the tip it saw, and misses the five Stream B blocks built since.
    ///
    /// Old rule (heaviest parent's work plus raw difficulty, both streams on one
    /// scale): the stale block's 512 beat the five blocks' 5 x 32, so it became
    /// the best tip and every node undid the five blocks. New rule: it loses, and
    /// accepting it undoes nothing.
    #[test]
    fn stale_stream_a_block_loses_to_newer_stream_b_blocks() {
        let g = block(vec![], 0, 1, T0);
        let a1 = block(vec![g.hash], 1, 512, T0 + 10);
        let mut newer = Vec::new();
        let mut parent = a1.hash;
        for i in 1..=5 {
            let b = stream_block(
                StreamType::StreamB,
                vec![parent],
                1 + i,
                32,
                T0 + 10 + 5 * i,
            );
            parent = b.hash;
            newer.push(b);
        }
        let tip = parent;
        let stale = block(vec![a1.hash], 2, 512, T0 + 36);

        let mut dag = CanonicalDag::default();
        let mut applied = AppliedOrder::default();
        for b in [&g, &a1].into_iter().chain(&newer) {
            let (h, n) = DagNode::of(b);
            dag.insert(h, n);
            let transition = dag.transition(&applied, 10).unwrap();
            follow(&mut applied, &transition);
        }
        assert_eq!(applied.last(), Some(tip));

        // What the old rule compared: raw difficulty added since the shared parent.
        let newer_difficulty: u64 = newer.iter().map(|b| b.header.difficulty).sum();
        assert!(stale.header.difficulty > newer_difficulty);

        let (h, n) = DagNode::of(&stale);
        dag.insert(h, n);
        assert_eq!(dag.work(&stale.hash), Some(1 + 512 + 512));
        assert_eq!(dag.work(&tip), Some(1 + 512 + 5 * 32 * 1_000_000));
        assert_eq!(dag.best_tip(), Some(tip));
        // No undo is allowed, and none is needed.
        assert!(dag.transition(&applied, 0).unwrap().is_empty());

        // The next block merges the stale block after everything applied.
        let next = stream_block(StreamType::StreamB, vec![tip, stale.hash], 7, 32, T0 + 40);
        let (h, n) = DagNode::of(&next);
        dag.insert(h, n);
        let transition = dag.transition(&applied, 0).unwrap();
        assert!(transition.undo.is_empty());
        assert_eq!(transition.apply, vec![stale.hash, next.hash]);
        assert_eq!(
            dag.work(&next.hash),
            Some(1 + 512 + 5 * 32 * 1_000_000 + 512 + 32 * 1_000_000)
        );
    }

    /// D3c merge bounds: depth below the selected parent and merge set size.
    #[test]
    fn test_merge_bounds() {
        let mut blocks = vec![block(vec![], 0, 10, T0)];
        // Main chain c1..c30: c_i has score i + 1.
        for n in 1..=30 {
            let parent = blocks.last().unwrap().hash;
            blocks.push(block(vec![parent], n, 10, T0 + 10 * n));
        }
        let c = |n: usize| blocks[n].hash;
        let (c3, c5, c20, c25, c30) = (c(3), c(5), c(20), c(25), c(30));
        let side = |parent: Hash, len: u64, t: u64| {
            let mut chain = Vec::new();
            let mut parent = parent;
            for i in 0..len {
                let b = block(vec![parent], 0, 1, t + i);
                parent = b.hash;
                chain.push(b);
            }
            chain
        };
        let old_branch = side(c5, 2, T0 + 5_000); // scores 7 and 8
        let new_branch = side(c20, 12, T0 + 6_000); // scores 22 to 33
        let old_parent = block(vec![c25, c3], 0, 1, T0 + 7_000); // merges nothing old
        let (s2, t2, t12, u1) = (
            old_branch[1].hash,
            new_branch[1].hash,
            new_branch[11].hash,
            old_parent.hash,
        );
        blocks.extend(old_branch);
        blocks.extend(new_branch);
        blocks.push(old_parent);
        let dag = dag_of(&blocks);

        // Depth 20 below c30 (score 31): the floor is score 11.
        assert_eq!(dag.check_merge_bounds(&[c30, t2], 20, 10), Ok(()));
        assert_eq!(
            dag.check_merge_bounds(&[c30, s2], 20, 10),
            Err(MergeBoundError::TooDeep {
                child: None,
                parent: s2,
                max_depth: 20
            })
        );
        // u1 is recent, but one of its parents is old, even though that parent is
        // in the selected parent's past.
        assert_eq!(
            dag.check_merge_bounds(&[c30, u1], 20, 10),
            Err(MergeBoundError::TooDeep {
                child: Some(u1),
                parent: c3,
                max_depth: 20
            })
        );
        // Twelve blocks to merge: refused at a limit of 10, accepted at 12.
        assert_eq!(
            dag.check_merge_bounds(&[c30, t12], 20, 10),
            Err(MergeBoundError::TooLarge { max_merge_set: 10 })
        );
        assert_eq!(dag.check_merge_bounds(&[c30, t12], 20, 12), Ok(()));
        // An old parent already in the selected parent's past is still too deep.
        assert!(dag.check_merge_bounds(&[c30, c5], 20, 10).is_err());

        // The miner keeps the best candidate and only those the bounds allow.
        let parents = dag.mergeable_parents(&[s2, u1, t2, c30, c30], 20, 10);
        assert_eq!(parents, vec![c30, t2]);
    }
}
