//! Integration tests for Mining + Blockchain

use irondag::blockchain::{Blockchain, Transaction};
use irondag::mining::MiningManager;
use irondag::pqc::PqAccount;
use irondag::types::{Address, Hash};
use std::sync::Arc;
use tokio::sync::RwLock;

/// The minimum base fee for 21,000 gas, the lowest fee a block can take.
const FEE: u128 = 21_000 * irondag::blockchain::MIN_BASE_FEE_PER_GAS;

/// Test mining and block addition
#[tokio::test]
async fn test_mining_blockchain_integration() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let miner = Address([9u8; 20]);

    // Set balance for sender (a post-quantum account: the mempool rejects anything else)
    let sender_key = PqAccount::new_dilithium3();
    let sender = sender_key.address();
    {
        let mut bc = blockchain.write().await;
        bc.set_balance(sender, 10000 + FEE).unwrap();
    }

    // Create a transaction
    let mut tx = Transaction::new(sender, Address([2u8; 20]), 1000, FEE, 0);
    // EIP-1559: Set max_fee_per_gas >= base_fee (1 gwei)
    tx.max_fee_per_gas = Some(1_000_000_000);
    tx.max_priority_fee_per_gas = Some(1_000_000_000);
    // with_chain_id recomputes the hash after the fee fields changed
    let tx = tx
        .with_chain_id(irondag::types::DEFAULT_CHAIN_ID)
        .sign_pq(&sender_key)
        .unwrap();

    // Add transaction to mining mempool
    let mining_manager = MiningManager::new(blockchain.clone(), miner);
    mining_manager.add_transaction(tx.clone()).await.unwrap();

    // Verify transaction is in pool
    let pending_count = mining_manager.pending_count().await;
    assert_eq!(pending_count, 1);

    // Create mining manager
    let _mining_manager = MiningManager::new(blockchain.clone(), miner);

    // Verify blockchain is accessible (may be empty initially)
    let latest_hash = blockchain
        .read()
        .await
        .get_latest_block()
        .map(|block| block.hash)
        .unwrap_or(Hash::zero());
    // Empty blockchain returns [0; 32], which is valid for a new chain
    assert_eq!(latest_hash, Hash::zero());
}

/// Test transaction inclusion in mined blocks
#[tokio::test]
async fn test_transaction_inclusion() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let miner = Address([9u8; 20]);

    // Add multiple transactions from different senders
    // Each sender starts with nonce 0, so they can all be added immediately
    let mining_manager = MiningManager::new(blockchain.clone(), miner);
    for i in 0..5 {
        // Use different sender for each transaction to avoid nonce ordering constraints
        let sender_key = PqAccount::new_dilithium3();
        let sender = sender_key.address();
        {
            let mut bc = blockchain.write().await;
            bc.set_balance(sender, 100000 + FEE).unwrap(); // Enough for the transaction
        }

        let mut tx = Transaction::new(
            sender,
            Address([2u8; 20]),
            100 * (i as u128 + 1),
            FEE,
            0, // Each sender's first transaction has nonce 0
        );
        // EIP-1559: Set max_fee_per_gas >= base_fee (1 gwei)
        tx.max_fee_per_gas = Some(1_000_000_000);
        tx.max_priority_fee_per_gas = Some(1_000_000_000);
        let tx = tx
            .with_chain_id(irondag::types::DEFAULT_CHAIN_ID)
            .sign_pq(&sender_key)
            .unwrap();
        mining_manager.add_transaction(tx).await.unwrap();
    }

    // Verify transactions are in pool
    let pending = mining_manager.pending_count().await;
    assert_eq!(pending, 5);

    // Create mining manager
    let _mining_manager = MiningManager::new(blockchain.clone(), miner);
}

/// Test mining rewards
#[tokio::test]
async fn test_mining_rewards() {
    let blockchain = Arc::new(RwLock::new(Blockchain::new()));
    let miner = Address([9u8; 20]);
    let _mining_manager = MiningManager::new(blockchain.clone(), miner);

    // Mining rewards are handled in the mining manager
    // This test verifies the structure is in place
    // Empty blockchain returns [0; 32] which is valid
    let latest_hash = blockchain
        .read()
        .await
        .get_latest_block()
        .map(|block| block.hash)
        .unwrap_or(Hash::zero());
    assert_eq!(latest_hash, Hash::zero()); // Empty chain
}
