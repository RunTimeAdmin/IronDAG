//! Fairness metrics for block production
//!
//! Tracks reordering distance, MEV patterns, and fairness scores
//! to provide transparency in block ordering and detect unfair practices

use crate::blockchain::{Block, Transaction};
use crate::types::{Address, Hash};
use std::collections::HashMap;

/// Fairness analyzer that tracks transaction ordering and MEV patterns
pub struct FairnessAnalyzer {
    transaction_arrival_times: HashMap<Hash, u64>,
    transaction_positions: HashMap<Hash, usize>,
}

/// Fairness metrics for a block
#[derive(Debug, Clone)]
pub struct FairnessMetrics {
    /// Average reordering distance (how far transactions moved from arrival order)
    pub reordering_distance: f64,
    /// Number of sandwich attack detections
    pub sandwich_detections: u64,
    /// Number of back-running detections
    pub backrun_detections: u64,
    /// Number of front-running detections
    pub frontrun_detections: u64,
    /// Estimated MEV value extracted (in base units)
    pub estimated_mev_value: u128,
    /// Overall fairness score (0.0 = unfair, 1.0 = fair)
    pub fairness_score: f64,
    /// Total transactions analyzed
    pub transaction_count: usize,
    /// Average time the transactions waited for this block (seconds)
    pub avg_transaction_age: f64,
    /// Fee concentration (Gini coefficient of fees)
    pub fee_concentration: f64,
}

impl FairnessAnalyzer {
    /// Create a new fairness analyzer
    pub fn new() -> Self {
        Self {
            transaction_arrival_times: HashMap::new(),
            transaction_positions: HashMap::new(),
        }
    }

    /// Record when a transaction arrived in the mempool
    pub fn record_transaction_arrival(&mut self, tx_hash: Hash, timestamp: u64) {
        super::bound_arrival_map(&mut self.transaction_arrival_times, timestamp);
        self.transaction_arrival_times.insert(tx_hash, timestamp);
    }

    /// Analyze a block for fairness metrics
    pub fn analyze_block(&self, block: &Block) -> FairnessMetrics {
        if block.transactions.is_empty() {
            return FairnessMetrics {
                reordering_distance: 0.0,
                sandwich_detections: 0,
                backrun_detections: 0,
                frontrun_detections: 0,
                estimated_mev_value: 0,
                fairness_score: 1.0,
                transaction_count: 0,
                avg_transaction_age: 0.0,
                fee_concentration: 0.0,
            };
        }

        let mut reordering_distances = Vec::new();
        let mut arrival_times: Vec<(usize, u64)> = Vec::new();

        // Collect the arrival times this node knows, in block order. A position counts
        // only those transactions: the others say nothing about the order of these.
        for tx in &block.transactions {
            if let Some(&arrival_time) = self.transaction_arrival_times.get(&tx.hash) {
                arrival_times.push((arrival_times.len(), arrival_time));
            }
        }

        // Sort by arrival time to get expected order
        arrival_times.sort_by_key(|(_, time)| *time);

        // Calculate reordering distance for each transaction
        for (expected_pos, (actual_pos, _)) in arrival_times.iter().enumerate() {
            let distance = (*actual_pos as f64 - expected_pos as f64).abs();
            reordering_distances.push(distance);
        }

        let avg_reordering = if !reordering_distances.is_empty() {
            reordering_distances.iter().sum::<f64>() / reordering_distances.len() as f64
        } else {
            0.0
        };

        // Detect MEV patterns
        let (sandwich, backrun, frontrun, mev_value) =
            self.detect_mev_patterns(&block.transactions);

        // Average age: how long the transactions waited, up to the block's own time
        let total_age: u64 = arrival_times
            .iter()
            .map(|(_, arrived)| block.header.timestamp.saturating_sub(*arrived))
            .sum();
        let avg_age = if arrival_times.is_empty() {
            0.0
        } else {
            total_age as f64 / arrival_times.len() as f64
        };

        // Calculate fee concentration (Gini coefficient)
        let fees: Vec<u128> = block.transactions.iter().map(|tx| tx.fee).collect();
        let fee_concentration = self.calculate_gini_coefficient(&fees);

        // Calculate fairness score
        // Lower reordering = higher fairness
        // No MEV = higher fairness
        // Lower fee concentration = higher fairness
        let max_expected_reordering = block.transactions.len() as f64 / 2.0;
        let reordering_penalty = (avg_reordering / max_expected_reordering.max(1.0)).min(1.0);
        let mev_penalty = if sandwich > 0 || backrun > 0 || frontrun > 0 {
            0.3 // Significant penalty for MEV
        } else {
            0.0
        };
        let concentration_penalty = fee_concentration * 0.2; // Penalty for high fee concentration

        let fairness_score =
            (1.0 - reordering_penalty * 0.4 - mev_penalty - concentration_penalty).max(0.0);

        FairnessMetrics {
            reordering_distance: avg_reordering,
            sandwich_detections: sandwich,
            backrun_detections: backrun,
            frontrun_detections: frontrun,
            estimated_mev_value: mev_value,
            fairness_score,
            transaction_count: block.transactions.len(),
            avg_transaction_age: avg_age,
            fee_concentration,
        }
    }

    /// Detect MEV patterns in transactions
    fn detect_mev_patterns(&self, transactions: &[Transaction]) -> (u64, u64, u64, u128) {
        let mut sandwich_count = 0u64;
        let mut backrun_count = 0u64;
        let mut frontrun_count = 0u64;
        let mut total_mev_value = 0u128;

        if transactions.len() < 2 {
            return (0, 0, 0, 0);
        }

        // Detect sandwich attacks: a call by A, one by B, another by A, all to one contract
        for i in 0..transactions.len().saturating_sub(2) {
            let tx1 = &transactions[i];
            let tx2 = &transactions[i + 1];
            let tx3 = &transactions[i + 2];

            if same_contract(tx1, tx2)
                && same_contract(tx2, tx3)
                && tx1.from == tx3.from
                && tx2.from != tx1.from
            {
                sandwich_count += 1;
                // Estimate MEV value (simplified: sum of fees from attacker txs)
                total_mev_value = total_mev_value
                    .saturating_add(tx1.fee)
                    .saturating_add(tx3.fee);
            }
        }

        // Detect back-running: transaction immediately after another with same target
        for i in 0..transactions.len().saturating_sub(1) {
            let tx1 = &transactions[i];
            let tx2 = &transactions[i + 1];

            // Same contract, different sender
            if same_contract(tx1, tx2) && tx1.from != tx2.from {
                if let (Some(&time1), Some(&time2)) = (
                    self.transaction_arrival_times.get(&tx1.hash),
                    self.transaction_arrival_times.get(&tx2.hash),
                ) {
                    // tx2 arrived after tx1 (back-running)
                    if time2 > time1 {
                        backrun_count += 1;
                        total_mev_value = total_mev_value.saturating_add(tx2.fee);
                    } else if time2 < time1 {
                        // tx1 arrived after tx2 but got ahead of it (front-running)
                        frontrun_count += 1;
                        total_mev_value = total_mev_value.saturating_add(tx1.fee);
                    }
                }
            }
        }

        (
            sandwich_count,
            backrun_count,
            frontrun_count,
            total_mev_value,
        )
    }

    /// Calculate Gini coefficient for fee distribution
    /// Returns value between 0.0 (perfect equality) and 1.0 (perfect inequality)
    fn calculate_gini_coefficient(&self, fees: &[u128]) -> f64 {
        if fees.is_empty() {
            return 0.0;
        }

        let mut sorted_fees = fees.to_vec();
        sorted_fees.sort();

        let n = sorted_fees.len() as f64;
        let sum: f64 = sorted_fees.iter().map(|fee| *fee as f64).sum();
        if sum == 0.0 {
            return 0.0;
        }

        // With the fees sorted, the sum of all pairwise differences is one weighted sum.
        let weighted: f64 = sorted_fees
            .iter()
            .enumerate()
            .map(|(i, fee)| (2.0 * (i as f64 + 1.0) - n - 1.0) * *fee as f64)
            .sum();

        weighted / (n * sum)
    }

    /// Get fairness score for a specific transaction position
    pub fn get_transaction_fairness(
        &self,
        tx_hash: &Hash,
        position: usize,
        total_txs: usize,
    ) -> f64 {
        if let Some(&_arrival_time) = self.transaction_arrival_times.get(tx_hash) {
            // Find expected position based on arrival time
            // This is simplified - in reality, we'd need all transactions to calculate properly
            let expected_pos = position; // Simplified: assume fair ordering
            let distance = (position as f64 - expected_pos as f64).abs();
            let max_distance = total_txs as f64 / 2.0;

            // Fairness decreases with distance from expected position
            1.0 - (distance / max_distance.max(1.0)).min(1.0)
        } else {
            0.5 // Unknown arrival time = medium fairness
        }
    }

    /// Clear old transaction data (to prevent memory growth)
    pub fn clear_old_data(&mut self, before_timestamp: u64) {
        self.transaction_arrival_times
            .retain(|_, &mut time| time >= before_timestamp);
        self.transaction_positions.clear();
    }
}

/// Both transactions are calls to one contract. A payment carries no data, and a
/// contract creation goes to the zero address.
fn same_contract(a: &Transaction, b: &Transaction) -> bool {
    a.to == b.to && a.to != Address::zero() && !a.data.is_empty() && !b.data.is_empty()
}

impl Default for FairnessAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::block::{Block, BlockHeader, Transaction};
    use crate::types::StreamType;

    fn hash_of(n: usize) -> Hash {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(n as u64).to_le_bytes());
        Hash(bytes)
    }

    /// Arrival times stay bounded: at the cap, entries older than the pool TTL are
    /// dropped, and a cap's worth of recent ones is cleared rather than kept growing.
    #[test]
    fn test_arrival_times_stay_bounded() {
        use crate::mining::{ARRIVAL_WINDOW_SECS, MAX_ARRIVAL_RECORDS};
        let mut analyzer = FairnessAnalyzer::new();
        for n in 0..MAX_ARRIVAL_RECORDS {
            analyzer.record_transaction_arrival(hash_of(n), 1_000);
        }
        assert_eq!(
            analyzer.transaction_arrival_times.len(),
            MAX_ARRIVAL_RECORDS
        );

        // Past the TTL: the old entries go, the new one stays.
        let later = 1_000 + ARRIVAL_WINDOW_SECS + 1;
        analyzer.record_transaction_arrival(hash_of(MAX_ARRIVAL_RECORDS), later);
        assert_eq!(analyzer.transaction_arrival_times.len(), 1);

        // All recent: the map is cleared instead of growing past the cap.
        for n in 0..MAX_ARRIVAL_RECORDS * 2 {
            analyzer.record_transaction_arrival(hash_of(n), later);
            assert!(analyzer.transaction_arrival_times.len() <= MAX_ARRIVAL_RECORDS);
        }

        // The periodic clean-up drops whatever is older than the cutoff.
        analyzer.clear_old_data(later + 1);
        assert!(analyzer.transaction_arrival_times.is_empty());
    }

    fn create_test_transaction(hash: Hash, from: [u8; 20], to: [u8; 20]) -> Transaction {
        let mut tx = Transaction::new(from, to, 1000, 100, 0);
        tx.hash = hash;
        tx
    }

    /// Equal fees give 0, one payer of four gives 3/4, and fees near the u128 limit
    /// do not overflow.
    #[test]
    fn test_fee_concentration() {
        let gini = |fees: &[u128]| FairnessAnalyzer::new().calculate_gini_coefficient(fees);
        assert!(gini(&[7, 7, 7]).abs() < 1e-9);
        assert!((gini(&[0, 10, 0, 0]) - 0.75).abs() < 1e-9);
        assert!((gini(&[1, 2, 3, 4]) - 0.25).abs() < 1e-9);
        assert!(gini(&[u128::MAX, u128::MAX]).abs() < 1e-9);
    }

    #[test]
    fn test_empty_block_fairness() {
        let analyzer = FairnessAnalyzer::new();
        let block = Block {
            header: BlockHeader::new(vec![], 0, StreamType::StreamA, 100, 1_000_000_000),
            transactions: vec![],
            hash: Hash([0u8; 32]),
        };

        let metrics = analyzer.analyze_block(&block);
        assert_eq!(metrics.fairness_score, 1.0);
        assert_eq!(metrics.transaction_count, 0);
    }

    /// A block of plain transfers, each to its own address, sealed at `timestamp`.
    fn block_at(timestamp: u64, hashes: &[u8]) -> Block {
        let mut header = BlockHeader::new(vec![], 0, StreamType::StreamA, 100, 1_000_000_000);
        header.timestamp = timestamp;
        Block {
            header,
            transactions: hashes
                .iter()
                .map(|&n| create_test_transaction(Hash([n; 32]), [n; 20], [n + 100; 20]))
                .collect(),
            hash: Hash([0u8; 32]),
        }
    }

    /// The age is how long the transactions waited for their block. It used to be
    /// measured to the time of the call, so it grew for as long as the block existed.
    #[test]
    fn test_age_is_measured_to_the_block() {
        let mut analyzer = FairnessAnalyzer::new();
        analyzer.record_transaction_arrival(Hash([1; 32]), 1_000);
        analyzer.record_transaction_arrival(Hash([2; 32]), 1_004);

        let metrics = analyzer.analyze_block(&block_at(1_010, &[1, 2]));
        assert_eq!(metrics.avg_transaction_age, 8.0);
    }

    /// Transactions this node never saw arrive say nothing about the order of the
    /// others. They used to push the known ones away from their expected places.
    #[test]
    fn test_unseen_transactions_are_not_reordering() {
        let mut analyzer = FairnessAnalyzer::new();
        analyzer.record_transaction_arrival(Hash([4; 32]), 1_000);
        analyzer.record_transaction_arrival(Hash([5; 32]), 1_001);

        let in_order = analyzer.analyze_block(&block_at(1_010, &[1, 2, 3, 4, 5]));
        assert_eq!(in_order.reordering_distance, 0.0);

        let swapped = analyzer.analyze_block(&block_at(1_010, &[1, 2, 3, 5, 4]));
        assert_eq!(swapped.reordering_distance, 1.0);
    }

    /// A block of calls to one contract, one per sender, in the order given. Each
    /// transaction's fee is its place in the block, from 1.
    fn calls_from(senders: &[u8]) -> Block {
        let mut block = block_at(1_010, &[]);
        for (i, &sender) in senders.iter().enumerate() {
            let place = i as u8 + 1;
            let mut tx = create_test_transaction(Hash([place; 32]), [sender; 20], [99; 20]);
            tx.data = vec![0xa9, 0x05, 0x9c, 0xbb];
            tx.fee = place as u128;
            block.transactions.push(tx);
        }
        block
    }

    /// A sandwich is one sender on both sides of someone else's call. Three different
    /// senders in a row used to count as one.
    #[test]
    fn test_sandwich_needs_one_sender_on_both_sides() {
        let analyzer = FairnessAnalyzer::new();

        let sandwich = analyzer.analyze_block(&calls_from(&[10, 20, 10]));
        assert_eq!(sandwich.sandwich_detections, 1);
        assert_eq!(sandwich.estimated_mev_value, 4);

        let strangers = analyzer.analyze_block(&calls_from(&[10, 20, 30]));
        assert_eq!(strangers.sandwich_detections, 0);
        assert_eq!(strangers.estimated_mev_value, 0);
    }

    /// Payments to one address hold no call to trade against, so they count as nothing.
    #[test]
    fn test_plain_payments_are_not_mev() {
        let mut block = calls_from(&[10, 20, 10]);
        let mut analyzer = FairnessAnalyzer::new();
        for (i, tx) in block.transactions.iter_mut().enumerate() {
            tx.data.clear();
            analyzer.record_transaction_arrival(tx.hash, 1_000 + i as u64);
        }

        let metrics = analyzer.analyze_block(&block);
        assert_eq!(metrics.sandwich_detections, 0);
        assert_eq!(metrics.backrun_detections, 0);
        assert_eq!(metrics.frontrun_detections, 0);
        assert_eq!(metrics.estimated_mev_value, 0);
    }

    /// The value of a front-run is the fee of the transaction that got ahead. It used
    /// to be the fee of the one left behind.
    #[test]
    fn test_front_run_counts_the_fee_of_the_one_ahead() {
        let mut analyzer = FairnessAnalyzer::new();
        analyzer.record_transaction_arrival(Hash([1; 32]), 1_005);
        analyzer.record_transaction_arrival(Hash([2; 32]), 1_000);

        let metrics = analyzer.analyze_block(&calls_from(&[10, 20]));
        assert_eq!(metrics.frontrun_detections, 1);
        assert_eq!(metrics.backrun_detections, 0);
        assert_eq!(metrics.estimated_mev_value, 1);
    }
}
