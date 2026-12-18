//! Transaction Ordering Policies
//!
//! Provides configurable ordering strategies for transaction inclusion in blocks
//! to support MEV-aware and fairness-oriented block production

use crate::blockchain::Transaction;
use crate::types::Hash;
use std::collections::HashMap;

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

/// Order transactions according to the specified policy
pub fn order_transactions(
    transactions: Vec<Transaction>,
    policy: OrderingPolicy,
    context: &mut OrderingContext,
) -> Vec<Transaction> {
    context.update_time();
    match policy {
        OrderingPolicy::Fifo => {
            // Already in arrival order (FIFO)
            transactions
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
            // EIP-1559: Sort by effective priority fee (descending), then by value (descending)
            // For now, we use the legacy fee field as a proxy for effective priority fee
            // since base_fee is not available in this context
            txs.sort_by(|a, b| {
                // For EIP-1559 transactions, use max_priority_fee_per_gas if available
                // Otherwise fall back to legacy fee calculation
                let fee_a = a.max_priority_fee_per_gas.unwrap_or(a.fee);
                let fee_b = b.max_priority_fee_per_gas.unwrap_or(b.fee);
                match fee_b.cmp(&fee_a) {
                    std::cmp::Ordering::Equal => b.value.cmp(&a.value),
                    other => other,
                }
            });
            txs
        }
        OrderingPolicy::Hybrid => {
            let mut txs = transactions.to_vec();
            // EIP-1559: Sort by: priority fee score (weighted) + age bonus
            // High priority fee transactions get priority, but old transactions get a boost

            // Use max_priority_fee_per_gas if available, otherwise fall back to fee
            let max_fee = txs
                .iter()
                .map(|t| t.max_priority_fee_per_gas.unwrap_or(t.fee))
                .max()
                .unwrap_or(1)
                // All-zero tips would make every fee score 0 / 0, which is NaN and
                // turns the comparison into "equal" for every pair.
                .max(1) as f64;

            txs.sort_by(|a, b| {
                let age_a = context.get_age(&a.hash) as f64;
                let age_b = context.get_age(&b.hash) as f64;

                // Priority fee score (normalized to 0-1)
                let fee_a = a.max_priority_fee_per_gas.unwrap_or(a.fee) as f64;
                let fee_b = b.max_priority_fee_per_gas.unwrap_or(b.fee) as f64;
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

                // Use max_priority_fee_per_gas if available, otherwise fall back to fee
                let fee_a = a.max_priority_fee_per_gas.unwrap_or(a.fee);
                let fee_b = b.max_priority_fee_per_gas.unwrap_or(b.fee);

                age_b.cmp(&age_a).then(fee_b.cmp(&fee_a))
            });
            txs
        }
    }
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

    #[test]
    fn test_fifo_ordering() {
        let mut context = OrderingContext::new();
        let t1 = create_tx(100, 1000);
        let t2 = create_tx(200, 2000);
        let t3 = create_tx(50, 500);

        let txs = vec![t1.clone(), t2.clone(), t3.clone()];
        let ordered = order_transactions(txs, OrderingPolicy::Fifo, &mut context);

        // Should maintain original order
        assert_eq!(ordered[0].hash, t1.hash);
        assert_eq!(ordered[1].hash, t2.hash);
        assert_eq!(ordered[2].hash, t3.hash);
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
