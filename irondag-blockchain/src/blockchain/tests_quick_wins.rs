//! Unit tests for quick win features: Time-Locked Transactions, Gasless Transactions, Reputation System

#[cfg(test)]
mod tests {
    use crate::blockchain::{Block, BlockHeader, Blockchain, Transaction};
    use crate::types::{Address, StreamType};

    /// Process one transaction the way block execution does: into a block overlay,
    /// which is then committed.
    fn process_in_block(blockchain: &mut Blockchain, tx: &Transaction) {
        let header = BlockHeader::new(vec![], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(header, vec![tx.clone()]);
        let guard = crate::blockchain::overlay::OverlayGuard::begin(&blockchain.block_overlay);
        futures::executor::block_on(blockchain.process_transaction(tx, &block)).unwrap();
        let overlay = guard.finish();
        let (_undo, effects) =
            futures::executor::block_on(blockchain.commit_block_state(&block, overlay)).unwrap();
        blockchain.apply_block_effects(&block, effects);
    }

    #[test]
    fn test_time_locked_transaction_block() {
        // Create a time-locked transaction that executes at block 10
        let from = Address([1u8; 20]);
        let to = Address([2u8; 20]);
        let value = 1000u128;
        let fee = 100u128;
        let nonce = 0u64;

        let tx = Transaction::new(from, to, value, fee, nonce).with_execute_at_block(10);

        // Transaction should not be ready at block 5
        assert!(!tx.is_ready_to_execute(5, 0));

        // Transaction should be ready at block 10
        assert!(tx.is_ready_to_execute(10, 0));

        // Transaction should be ready at block 15
        assert!(tx.is_ready_to_execute(15, 0));
    }

    #[test]
    fn test_time_locked_transaction_timestamp() {
        let from = Address([1u8; 20]);
        let to = Address([2u8; 20]);
        let value = 1000u128;
        let fee = 100u128;
        let nonce = 0u64;

        let tx = Transaction::new(from, to, value, fee, nonce).with_execute_at_timestamp(1000);

        // Transaction should not be ready at timestamp 500
        assert!(!tx.is_ready_to_execute(0, 500));

        // Transaction should be ready at timestamp 1000
        assert!(tx.is_ready_to_execute(0, 1000));

        // Transaction should be ready at timestamp 1500
        assert!(tx.is_ready_to_execute(0, 1500));
    }

    #[test]
    fn test_time_locked_transaction_both() {
        let from = Address([1u8; 20]);
        let to = Address([2u8; 20]);
        let value = 1000u128;
        let fee = 100u128;
        let nonce = 0u64;

        let tx = Transaction::new(from, to, value, fee, nonce)
            .with_execute_at_block(10)
            .with_execute_at_timestamp(1000);

        // Not ready: block too low
        assert!(!tx.is_ready_to_execute(5, 1500));

        // Not ready: timestamp too low
        assert!(!tx.is_ready_to_execute(15, 500));

        // Ready: both conditions met
        assert!(tx.is_ready_to_execute(15, 1500));
    }

    #[test]
    fn test_gasless_transaction() {
        let from = Address([1u8; 20]);
        let to = Address([2u8; 20]);
        let sponsor = Address([3u8; 20]);
        let value = 1000u128;
        let fee = 100u128;
        let nonce = 0u64;

        let tx = Transaction::new(from, to, value, fee, nonce).with_sponsor(sponsor);

        assert!(tx.sponsor.is_some());
        assert_eq!(tx.sponsor, Some(sponsor));
    }

    #[test]
    fn test_gasless_transaction_processing() {
        let mut blockchain = Blockchain::new();

        // Set up balances
        blockchain.set_balance(Address([1u8; 20]), 2000).unwrap(); // Sender has enough for value
        blockchain.set_balance(Address([3u8; 20]), 21_500).unwrap(); // Sponsor has enough for fee
        blockchain.set_balance(Address([2u8; 20]), 0).unwrap(); // Receiver starts at 0

        let from = Address([1u8; 20]);
        let to = Address([2u8; 20]);
        let sponsor = Address([3u8; 20]);
        let value = 1000u128;
        // 1 per gas: a transfer is charged 21,000.
        let fee = 21_000u128;
        let nonce = 0u64;

        let tx = Transaction::new(from, to, value, fee, nonce).with_sponsor(sponsor);

        // Process transaction
        process_in_block(&mut blockchain, &tx);

        // Check balances
        assert_eq!(blockchain.get_balance(from), 1000); // Value deducted
        assert_eq!(blockchain.get_balance(sponsor), 500); // Fee deducted
        assert_eq!(blockchain.get_balance(to), 1000); // Value received
    }

    #[test]
    fn test_regular_transaction_processing() {
        let mut blockchain = Blockchain::new();

        // Set up balances
        blockchain.set_balance(Address([1u8; 20]), 23_000).unwrap(); // Sender has enough for value + fee
        blockchain.set_balance(Address([2u8; 20]), 0).unwrap(); // Receiver starts at 0

        let from = Address([1u8; 20]);
        let to = Address([2u8; 20]);
        let value = 1000u128;
        // 1 per gas: a transfer is charged 21,000.
        let fee = 21_000u128;
        let nonce = 0u64;

        let tx = Transaction::new(from, to, value, fee, nonce);

        // Process transaction
        process_in_block(&mut blockchain, &tx);

        // Check balances
        assert_eq!(blockchain.get_balance(from), 1_000); // Value + fee deducted
        assert_eq!(blockchain.get_balance(to), 1000); // Value received
    }
}
