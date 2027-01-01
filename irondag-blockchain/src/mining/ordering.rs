//! Transaction Ordering Policies
//!
//! Provides configurable ordering strategies for transaction inclusion in blocks
//! to support MEV-aware and fairness-oriented block production

use super::inclusion_rank;
use crate::blockchain::Transaction;
use crate::types::{Address, Hash};
use std::collections::{HashMap, VecDeque};

/// Transaction ordering policy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderingPolicy {
    /// First-In-First-Out (arrival order) - most fair
    Fifo,
    /// Random ordering - prevents front-running
    Random,
    /// Fee-based ordering (highest fee first) - maximizes miner revenue
    FeeBased,
    /// Hybrid: FIFO with fee boost for high-value transactions
    Hybrid,
    /// Time-weighted fairness: prioritize older transactions but allow fee boosts
    TimeWeighted,
}

impl OrderingPolicy {
    /// Get default ordering policy
    pub fn default() -> Self {
        OrderingPolicy::Fifo
    }

    /// Get policy name
    pub fn name(&self) -> &'static str {
        match self {
            OrderingPolicy::Fifo => "FIFO",
            OrderingPolicy::Random => "Random",
            OrderingPolicy::FeeBased => "Fee-Based",
            OrderingPolicy::Hybrid => "Hybrid",
            OrderingPolicy::TimeWeighted => "Time-Weighted",
        }
    }
}

/// Transaction ordering context
pub struct OrderingContext {
    /// Arrival times for transactions (tx_hash -> timestamp)
    arrival_times: HashMap<Hash, u64>,
    /// Current timestamp
    current_time: u64,
}

impl OrderingContext {
    /// Create new ordering context
    pub fn new() -> Self {
        Self {
            arrival_times: HashMap::new(),
            current_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    /// Record transaction arrival
    pub fn record_arrival(&mut self, tx_hash: Hash, timestamp: u64) {
        super::bound_arrival_map(&mut self.arrival_times, timestamp);
        self.arrival_times.insert(tx_hash, timestamp);
    }

    /// Drop arrival times recorded before `cutoff` (unix seconds).
    pub fn prune_before(&mut self, cutoff: u64) {
        self.arrival_times
            .retain(|_, &mut arrived| arrived >= cutoff);
    }

    /// Get transaction age in seconds
    pub fn get_age(&self, tx_hash: &Hash) -> u64 {
        if let Some(&arrival) = self.arrival_times.get(tx_hash) {
            self.current_time.saturating_sub(arrival)
        } else {
            0
        }
    }

    #[cfg(test)]
    pub(crate) fn has_arrival(&self, tx_hash: &Hash) -> bool {
        self.arrival_times.contains_key(tx_hash)
    }

    /// Update current time
    pub fn update_time(&mut self) {
        self.current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }
}

/// Order transactions according to the specified policy. A sender's transactions stay
/// in nonce order, because a block skips one that comes before its turn.
pub fn order_transactions(
    transactions: Vec<Transaction>,
    policy: OrderingPolicy,
    context: &mut OrderingContext,
) -> Vec<Transaction> {
    context.update_time();
    let ordered = match policy {
        OrderingPolicy::Fifo => {
            let mut txs = transactions;
            // By the second each arrived; within a second they stay as they came.
            txs.sort_by_key(|tx| {
                context
                    .arrival_times
                    .get(&tx.hash)
                    .copied()
                    .unwrap_or(u64::MAX)
            });
            txs
        }
        OrderingPolicy::Random => {
            use rand::Rng;
            let mut txs = transactions;
            // Fisher-Yates shuffle
            let mut rng = rand::thread_rng();
            for i in (1..txs.len()).rev() {
                let j = rng.gen_range(0..=i);
                txs.swap(i, j);
            }
            txs
        }
        OrderingPolicy::FeeBased => {
            let mut txs = transactions;
            // By the tip the transaction can pay (`inclusion_rank`), then by value.
            txs.sort_by(|a, b| {
                inclusion_rank(b)
                    .cmp(&inclusion_rank(a))
                    .then(b.value.cmp(&a.value))
            });
            txs
        }
        OrderingPolicy::Hybrid => {
            let mut txs = transactions.to_vec();
            // EIP-1559: Sort by: priority fee score (weighted) + age bonus
            // High priority fee transactions get priority, but old transactions get a boost

            // The tip each can pay per gas (`inclusion_rank`).
            let max_fee = txs
                .iter()
                .map(|t| inclusion_rank(t).0)
                .max()
                .unwrap_or(1)
                // All-zero tips would make every fee score 0 / 0, which is NaN and
                // turns the comparison into "equal" for every pair.
                .max(1) as f64;

            txs.sort_by(|a, b| {
                let age_a = context.get_age(&a.hash) as f64;
                let age_b = context.get_age(&b.hash) as f64;

                // Priority fee score (normalized to 0-1)
                let fee_a = inclusion_rank(a).0 as f64;
                let fee_b = inclusion_rank(b).0 as f64;
                let fee_score_a = (fee_a / max_fee) * 0.7;
                let fee_score_b = (fee_b / max_fee) * 0.7;

                // Age bonus (normalized, max age = 60 seconds)
                let age_bonus_a = (age_a.min(60.0) / 60.0) * 0.3;
                let age_bonus_b = (age_b.min(60.0) / 60.0) * 0.3;

                let score_a = fee_score_a + age_bonus_a;
                let score_b = fee_score_b + age_bonus_b;

                score_b
                    .partial_cmp(&score_a)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            txs
        }
        OrderingPolicy::TimeWeighted => {
            let mut txs = transactions;
            // EIP-1559: Sort by: age (primary) + priority fee boost (secondary)
            // Older transactions get priority, but high priority fees can boost position
            txs.sort_by(|a, b| {
                // Ages in steps of 5 seconds: within a step the fee decides. (A plain
                // "within 5 seconds of each other" is not a consistent sort order.)
                let age_a = context.get_age(&a.hash) / 5;
                let age_b = context.get_age(&b.hash) / 5;

                // Then by the tip each can pay (`inclusion_rank`).
                age_b
                    .cmp(&age_a)
                    .then(inclusion_rank(b).cmp(&inclusion_rank(a)))
            });
            txs
        }
    };
    in_nonce_order(ordered)
}

/// Each sender's transactions in nonce order, in the places that sender already has.
/// Two with the same nonce stay as the policy put them.
fn in_nonce_order(txs: Vec<Transaction>) -> Vec<Transaction> {
    let places: Vec<Address> = txs.iter().map(|tx| tx.from).collect();
    let mut by_sender: HashMap<Address, VecDeque<Transaction>> = HashMap::new();
    for tx in txs {
        by_sender.entry(tx.from).or_default().push_back(tx);
    }
    for queue in by_sender.values_mut() {
        queue.make_contiguous().sort_by_key(|tx| tx.nonce);
    }
    places
        .iter()
        .filter_map(|sender| by_sender.get_mut(sender)?.pop_front())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::block::Transaction;

    /// Same bound as the fairness map: old entries go at the cap, recent ones are
    /// cleared rather than kept growing, and prune_before drops older entries.
    #[test]
    fn test_arrival_times_stay_bounded() {
        use crate::mining::{ARRIVAL_WINDOW_SECS, MAX_ARRIVAL_RECORDS};
        let hash_of = |n: usize| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_le_bytes());
            Hash(bytes)
        };
        let mut context = OrderingContext::new();
        for n in 0..MAX_ARRIVAL_RECORDS {
            context.record_arrival(hash_of(n), 1_000);
        }
        let later = 1_000 + ARRIVAL_WINDOW_SECS + 1;
        context.record_arrival(hash_of(MAX_ARRIVAL_RECORDS), later);
        assert_eq!(context.arrival_times.len(), 1);

        for n in 0..MAX_ARRIVAL_RECORDS * 2 {
            context.record_arrival(hash_of(n), later);
            assert!(context.arrival_times.len() <= MAX_ARRIVAL_RECORDS);
        }

        context.prune_before(later + 1);
        assert!(context.arrival_times.is_empty());
    }

    fn create_tx(fee: u128, value: u128) -> Transaction {
        Transaction::new([0u8; 20], [0u8; 20], value, fee, 0)
    }

    /// With no tips at all the age bonus still orders the transactions: the fee
    /// score used to be 0 / 0, NaN, which made every pair compare equal.
    #[test]
    fn test_hybrid_orders_by_age_when_no_tx_pays_a_tip() {
        let mut context = OrderingContext::new();
        let now = context.current_time;
        let newer = create_tx(0, 1);
        let older = create_tx(0, 2);
        context.record_arrival(newer.hash, now);
        context.record_arrival(older.hash, now - 50);

        let ordered = order_transactions(
            vec![newer.clone(), older.clone()],
            OrderingPolicy::Hybrid,
            &mut context,
        );
        assert_eq!(ordered[0].hash, older.hash);
        assert_eq!(ordered[1].hash, newer.hash);
    }

    /// First in, first out goes by arrival. The pool hands its transactions over by
    /// fee, and they used to stay in that order. One with no recorded arrival is last.
    #[test]
    fn test_fifo_ordering() {
        let mut context = OrderingContext::new();
        let (first, second, third) = (create_tx(50, 1), create_tx(100, 2), create_tx(200, 3));
        let unknown = create_tx(300, 4);
        context.record_arrival(third.hash, 1_002);
        context.record_arrival(first.hash, 1_000);
        context.record_arrival(second.hash, 1_001);

        let by_fee = vec![
            unknown.clone(),
            third.clone(),
            second.clone(),
            first.clone(),
        ];
        let ordered = order_transactions(by_fee, OrderingPolicy::Fifo, &mut context);
        let hashes: Vec<_> = ordered.iter().map(|tx| tx.hash).collect();
        assert_eq!(hashes, [first.hash, second.hash, third.hash, unknown.hash]);
    }

    /// Whatever the policy, a sender's transactions stay in nonce order, in the places
    /// the policy gave that sender. One ahead of its turn is skipped by the block.
    #[test]
    fn test_every_policy_keeps_a_senders_nonce_order() {
        let from = |sender: u8, nonce: u64, fee: u128| {
            Transaction::new([sender; 20], [9u8; 20], 0, fee, nonce)
        };
        // The later nonces came first and pay more.
        let txs = vec![
            from(1, 2, 300),
            from(2, 0, 250),
            from(1, 1, 200),
            from(1, 0, 100),
        ];
        for policy in [
            OrderingPolicy::Fifo,
            OrderingPolicy::Random,
            OrderingPolicy::FeeBased,
            OrderingPolicy::Hybrid,
            OrderingPolicy::TimeWeighted,
        ] {
            let mut context = OrderingContext::new();
            for (i, tx) in txs.iter().enumerate() {
                context.record_arrival(tx.hash, 1_000 + i as u64);
            }
            let ordered = order_transactions(txs.clone(), policy, &mut context);
            let nonces: Vec<_> = ordered
                .iter()
                .filter(|tx| tx.from == Address([1; 20]))
                .map(|tx| tx.nonce)
                .collect();
            assert_eq!(nonces, [0, 1, 2], "{}", policy.name());
            assert_eq!(ordered.len(), 4);
        }
    }

    /// Ages are read at the current time, not at the context's creation: the older
    /// transaction goes first, and within the same 5 seconds the higher fee does.
    #[test]
    fn test_time_weighted_ordering() {
        let mut context = OrderingContext::new();
        // As in a node that has been up for a while.
        let now = context.current_time;
        context.current_time = now - 1_000;
        let (old, low, high) = (create_tx(50, 1), create_tx(100, 2), create_tx(200, 3));
        context.record_arrival(old.hash, now - 600);
        context.record_arrival(low.hash, now + 1_000);
        context.record_arrival(high.hash, now + 1_000);

        let txs = vec![low.clone(), high.clone(), old.clone()];
        let ordered = order_transactions(txs, OrderingPolicy::TimeWeighted, &mut context);
        let hashes: Vec<_> = ordered.iter().map(|tx| tx.hash).collect();
        assert_eq!(hashes, [old.hash, high.hash, low.hash]);
    }

    #[test]
    fn test_fee_based_ordering() {
        let mut context = OrderingContext::new();
        let t1 = create_tx(100, 1000);
        let t2 = create_tx(200, 2000);
        let t3 = create_tx(50, 500);

        let txs = vec![t1.clone(), t2.clone(), t3.clone()];
        let ordered = order_transactions(txs, OrderingPolicy::FeeBased, &mut context);

        // Should be ordered by fee (descending)
        assert_eq!(ordered[0].hash, t2.hash); // Highest fee
        assert_eq!(ordered[1].hash, t1.hash);
        assert_eq!(ordered[2].hash, t3.hash); // Lowest fee
    }
}
