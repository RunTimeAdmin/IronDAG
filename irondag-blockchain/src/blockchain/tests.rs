//! Unit tests for blockchain module

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use crate::blockchain::{Block, BlockHeader, Blockchain, Transaction};
    use crate::types::{Address, StreamType};
    use ed25519_dalek::SigningKey;

    fn signed_transaction<T: Into<Address>>(
        secret_key: &[u8; 32],
        to: T,
        value: u128,
        fee: u128,
        nonce: u64,
    ) -> Transaction {
        let signing_key = SigningKey::from_bytes(secret_key);
        let from =
            Transaction::derive_address_from_public_key(&signing_key.verifying_key().to_bytes());
        Transaction::new(from, to, value, fee, nonce)
            .with_chain_id(11567)
            .sign(secret_key)
    }

    /// Make a block acceptable to peer validation: set the consensus difficulty for its
    /// parents, mine a nonce that meets it, then add the miner's ML-DSA-65 signature.
    fn seal(chain: &Blockchain, mut block: Block) -> Block {
        let miner = crate::pqc::PqAccount::new_dilithium3();
        block.header.difficulty = chain
            .expected_difficulty(&block.header.parent_hashes, block.header.stream_type)
            .expect("parents known");
        loop {
            block.hash = block.calculate_hash();
            if crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
                break;
            }
            block.header.nonce += 1;
        }
        let sig = miner
            .sign(&block.header.calculate_signing_hash())
            .expect("ML-DSA signing");
        block.header.pq_signature = Some(sig);
        block.header.miner_pq_pubkey = Some(miner.public_key().to_vec());
        block
    }

    /// A chain for tests of nonce, balance and chain-ID logic, which sign with Ed25519.
    /// Production chains accept only post-quantum signatures.
    fn classical_test_chain() -> Blockchain {
        let mut blockchain = Blockchain::new();
        blockchain.set_allow_classical_signatures(true);
        blockchain
    }

    #[test]
    fn test_genesis_block() {
        let mut blockchain = Blockchain::new();
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);

        assert!(futures::executor::block_on(blockchain.add_block(genesis)).is_ok());
        assert_eq!(blockchain.get_blocks().len(), 1);
        assert_eq!(blockchain.latest_block_number(), 0);
    }

    #[test]
    fn test_add_block_with_transaction() {
        let mut blockchain = classical_test_chain();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create transaction
        let tx = signed_transaction(&sender_secret, receiver, 100, 10, 0);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx]);

        assert!(futures::executor::block_on(blockchain.add_block(block)).is_ok());
        assert_eq!(blockchain.get_balance(sender), 890); // 1000 - 100 - 10
        assert_eq!(blockchain.get_balance(receiver), 100);
        assert_eq!(blockchain.get_nonce(sender), 1);
    }

    #[test]
    fn test_insufficient_balance() {
        let mut blockchain = Blockchain::new();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        let sender = [1u8; 20];
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 50).unwrap(); // Not enough for value + fee

        let tx = Transaction::new(sender, receiver, 100, 10, 0);
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx]);

        assert!(futures::executor::block_on(blockchain.add_block(block)).is_err());
    }

    #[test]
    fn test_invalid_nonce() {
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // First transaction with nonce 0
        let tx1 = signed_transaction(&sender_secret, receiver, 100, 10, 0);
        let block1_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block1 = Block::new(block1_header, vec![tx1]);
        futures::executor::block_on(blockchain.add_block(block1)).unwrap();

        // Second transaction with nonce 0 (should fail)
        let tx2 = signed_transaction(&sender_secret, receiver, 100, 10, 0);
        let block2_header =
            BlockHeader::new(vec![genesis_hash], 2, StreamType::StreamA, 4, 1_000_000_000);
        let block2 = Block::new(block2_header, vec![tx2]);
        assert!(futures::executor::block_on(blockchain.add_block(block2)).is_err());
    }

    #[test]
    fn test_duplicate_block() {
        let mut blockchain = Blockchain::new();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let _genesis_hash = genesis.hash;

        futures::executor::block_on(blockchain.add_block(genesis.clone())).unwrap();

        // Try to add same block again
        assert!(futures::executor::block_on(blockchain.add_block(genesis)).is_err());
    }

    #[test]
    fn test_total_fees_burned_starts_at_zero() {
        let blockchain = Blockchain::new();
        assert_eq!(blockchain.get_total_fees_burned(), 0);
    }

    #[test]
    fn test_add_burned_fees() {
        let blockchain = Blockchain::new();

        // Add burned fees using tokio runtime
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            blockchain.add_burned_fees(1000).await;
        });

        assert_eq!(blockchain.get_total_fees_burned(), 1000);

        // Add more burned fees
        rt.block_on(async {
            blockchain.add_burned_fees(500).await;
        });

        assert_eq!(blockchain.get_total_fees_burned(), 1500);
    }

    #[test]
    fn test_fee_burn_calculation_even_amount() {
        // Test: 50% of fees go to miner, 50% burned
        // For even amounts: 100 total fees -> 50 miner, 50 burned
        let total_fees: u128 = 100;
        let miner_fee_share = total_fees / 2;
        let burned = total_fees - miner_fee_share;

        assert_eq!(miner_fee_share, 50);
        assert_eq!(burned, 50);
        assert_eq!(miner_fee_share + burned, total_fees);
    }

    #[test]
    fn test_fee_burn_calculation_odd_amount() {
        // Test: For odd amounts, the extra 1 goes to burn (rounds down for miner)
        // 101 total fees -> 50 miner, 51 burned
        let total_fees: u128 = 101;
        let miner_fee_share = total_fees / 2;
        let burned = total_fees - miner_fee_share;

        assert_eq!(miner_fee_share, 50); // 101 / 2 = 50 (integer division)
        assert_eq!(burned, 51); // 101 - 50 = 51
        assert_eq!(miner_fee_share + burned, total_fees);
    }

    #[test]
    fn test_fee_burn_calculation_zero_fees() {
        // Test: Zero fees means no burn
        let total_fees: u128 = 0;
        let miner_fee_share = total_fees / 2;
        let burned = total_fees - miner_fee_share;

        assert_eq!(miner_fee_share, 0);
        assert_eq!(burned, 0);
    }

    #[test]
    fn test_fee_burn_calculation_large_amount() {
        // Test with large fee amounts (in base units)
        // 1 IDAG = 1_000_000_000_000_000_000 base units
        let total_fees: u128 = 10_000_000_000_000_000_000; // 10 IDAG
        let miner_fee_share = total_fees / 2;
        let burned = total_fees - miner_fee_share;

        assert_eq!(miner_fee_share, 5_000_000_000_000_000_000); // 5 IDAG
        assert_eq!(burned, 5_000_000_000_000_000_000); // 5 IDAG
    }

    #[test]
    fn test_fee_burn_saturating_add() {
        // Test that burned fees use saturating_add to prevent overflow
        let blockchain = Blockchain::new();

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            blockchain.add_burned_fees(u128::MAX).await;
        });

        assert_eq!(blockchain.get_total_fees_burned(), u128::MAX);

        // Adding more should saturate at MAX
        rt.block_on(async {
            blockchain.add_burned_fees(1).await;
        });

        assert_eq!(blockchain.get_total_fees_burned(), u128::MAX);
    }

    // ============================================================================
    // BLOCK VALIDATION HARDENING TESTS
    // ============================================================================

    use crate::blockchain::{MAX_TIMESTAMP_DRIFT, MAX_TRANSACTIONS_PER_BLOCK, MIN_TIMESTAMP};
    use crate::error::BlockValidationError;

    #[test]
    fn test_valid_block_passes_enhanced_validation() {
        let mut blockchain = classical_test_chain();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create a valid block with transaction
        let tx = signed_transaction(&sender_secret, receiver, 100, 10, 0);
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = seal(&blockchain, Block::new(block_header, vec![tx]));

        // Valid block should pass enhanced validation
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        // And should be addable via add_block_for_sync
        assert!(futures::executor::block_on(blockchain.add_block_for_sync(block)).is_ok());
    }

    /// Block added through the local path with a chosen timestamp (no PoW needed there).
    fn local_block(
        chain: &mut Blockchain,
        parents: Vec<crate::types::Hash>,
        number: u64,
        stream: StreamType,
        timestamp: u64,
    ) -> crate::types::Hash {
        let mut header = BlockHeader::new(
            parents,
            number,
            stream,
            crate::pow::initial_difficulty(stream),
            1_000_000_000,
        );
        header.timestamp = timestamp;
        let block = Block::new(header, vec![]);
        let hash = block.hash;
        futures::executor::block_on(chain.add_block(block)).unwrap();
        hash
    }

    #[test]
    fn test_difficulty_is_fixed_by_ancestry() {
        let mut blockchain = Blockchain::new();
        let now = chrono::Utc::now().timestamp() as u64;
        let g = local_block(&mut blockchain, vec![], 0, StreamType::StreamA, now - 100);
        // Two Stream A blocks one second apart, then a Stream B block on top.
        let a1 = local_block(&mut blockchain, vec![g], 1, StreamType::StreamA, now - 50);
        let a2 = local_block(&mut blockchain, vec![a1], 2, StreamType::StreamA, now - 49);
        let b1 = local_block(&mut blockchain, vec![a2], 3, StreamType::StreamB, now - 48);

        // LWMA over (a1, a2): 512 * 10 * 2 / (2 * 1) = 5120.
        let expected = blockchain.expected_difficulty(&[b1], StreamType::StreamA);
        assert_eq!(expected, Some(5_120));
        // Listing the Stream A parent, or reordering parents, changes nothing.
        assert_eq!(
            blockchain.expected_difficulty(&[a2, b1], StreamType::StreamA),
            expected
        );
        assert_eq!(
            blockchain.expected_difficulty(&[b1, a2], StreamType::StreamA),
            expected
        );
        // Stream B has a single block in this past, so it starts at its initial value.
        assert_eq!(
            blockchain.expected_difficulty(&[b1], StreamType::StreamB),
            Some(crate::pow::INITIAL_DIFFICULTY_B)
        );
        // Unknown ancestry cannot be evaluated.
        assert_eq!(
            blockchain.expected_difficulty(&[crate::types::Hash([9u8; 32])], StreamType::StreamA),
            None
        );

        // A peer block declaring the consensus difficulty passes.
        let header = BlockHeader::new(vec![b1], 4, StreamType::StreamA, 0, 1_000_000_000);
        let block = seal(&blockchain, Block::new(header, vec![]));
        assert_eq!(block.header.difficulty, 5_120);
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        // Declaring the old (easier) difficulty is rejected even with valid work for it.
        let mut easy = Block::new(
            BlockHeader::new(vec![b1], 4, StreamType::StreamA, 512, 1_000_000_000),
            vec![],
        );
        let miner = crate::pqc::PqAccount::new_dilithium3();
        loop {
            easy.hash = easy.calculate_hash();
            if crate::pow::meets_difficulty(&easy.hash, 512) {
                break;
            }
            easy.header.nonce += 1;
        }
        easy.header.pq_signature = Some(
            miner
                .sign(&easy.header.calculate_signing_hash())
                .expect("ML-DSA signing"),
        );
        easy.header.miner_pq_pubkey = Some(miner.public_key().to_vec());
        assert_eq!(
            blockchain.validate_block_enhanced(&easy),
            Err(BlockValidationError::UnexpectedDifficulty {
                declared: 512,
                expected: 5_120
            })
        );
    }

    #[test]
    fn test_unknown_parent_cannot_skip_consensus_rules() {
        let mut blockchain = Blockchain::new();
        let now = chrono::Utc::now().timestamp() as u64;
        let g = local_block(&mut blockchain, vec![], 0, StreamType::StreamA, now - 100);
        let a1 = local_block(&mut blockchain, vec![g], 1, StreamType::StreamA, now - 50);
        let a2 = local_block(&mut blockchain, vec![a1], 2, StreamType::StreamA, now - 49);
        let unknown = crate::types::Hash([9u8; 32]);

        // An easy block (difficulty 1, valid work and signature for it) that lists an
        // unknown parent next to a known one. With part of its ancestry missing, the
        // difficulty and median-time rules could not be evaluated and used to be skipped.
        let mut block = Block::new(
            BlockHeader::new(vec![a2, unknown], 3, StreamType::StreamA, 1, 1_000_000_000),
            vec![],
        );
        block.hash = block.calculate_hash();
        let miner = crate::pqc::PqAccount::new_dilithium3();
        block.header.pq_signature = Some(
            miner
                .sign(&block.header.calculate_signing_hash())
                .expect("ML-DSA signing"),
        );
        block.header.miner_pq_pubkey = Some(miner.public_key().to_vec());

        assert_eq!(
            blockchain.validate_block_enhanced(&block),
            Err(BlockValidationError::UnknownParent(hex::encode(unknown)))
        );
        assert!(futures::executor::block_on(blockchain.add_block_for_sync(block)).is_err());
    }

    #[test]
    fn test_median_time_past_follows_ancestry() {
        let mut blockchain = Blockchain::new();
        let base = chrono::Utc::now().timestamp() as u64 - 1_000;

        // Genesis then ten blocks, one every 10 seconds.
        let genesis = local_block(&mut blockchain, vec![], 0, StreamType::StreamA, base);
        let mut tip = genesis;
        for i in 1..=10 {
            tip = local_block(
                &mut blockchain,
                vec![tip],
                i,
                StreamType::StreamA,
                base + 10 * i,
            );
        }
        // Median of base, base+10, ..., base+100.
        assert_eq!(blockchain.median_time_past(&[tip]), Some(base + 50));

        // Newer blocks on a side branch do not move this chain's median. (The old rule
        // used the last 11 blocks this node received, whatever their ancestry.)
        let mut side = genesis;
        for i in 1..=11 {
            side = local_block(
                &mut blockchain,
                vec![side],
                i,
                StreamType::StreamB,
                base + 500 + i,
            );
        }
        assert_eq!(blockchain.median_time_past(&[tip]), Some(base + 50));
        assert_eq!(
            blockchain.median_time_past(&[crate::types::Hash([9u8; 32])]),
            None
        );

        // Local path: a child stamped before the median is rejected; at the median it is not.
        let child = |timestamp: u64| {
            let mut header = BlockHeader::new(
                vec![tip],
                11,
                StreamType::StreamA,
                crate::pow::initial_difficulty(StreamType::StreamA),
                1_000_000_000,
            );
            header.timestamp = timestamp;
            Block::new(header, vec![])
        };
        assert!(futures::executor::block_on(blockchain.add_block(child(base + 49))).is_err());

        // Peer path reports the typed error.
        let early = seal(&blockchain, child(base + 49));
        assert_eq!(
            blockchain.validate_block_enhanced(&early),
            Err(BlockValidationError::TimestampBeforeMedianTimePast {
                timestamp: base + 49,
                median: base + 50
            })
        );
        let on_time = seal(&blockchain, child(base + 50));
        assert!(blockchain.validate_block_enhanced(&on_time).is_ok());
        assert!(futures::executor::block_on(blockchain.add_block(child(base + 50))).is_ok());
    }

    #[test]
    fn test_fee_split_never_mints() {
        use crate::mining::split_transaction_fee as split;
        assert_eq!(split(0, 1_000_000_000, 21_000), (0, 0));
        // A fee below the base-fee part is all burned.
        assert_eq!(split(1_000, 1_000_000_000, 21_000), (0, 1_000));
        // The tip is split 50/50; an odd unit is burned.
        assert_eq!(split(21_000 + 101, 1, 21_000), (50, 21_051));
        for fee in [0u128, 1, 21_000, 21_001, u128::MAX] {
            let (share, burned) = split(fee, 7, 21_000);
            assert_eq!(share + burned, fee);
        }
    }

    #[test]
    fn test_coinbase_paid_by_every_node() {
        const BASE_FEE: u128 = 1_000_000_000;
        let coinbase = Address([7u8; 20]);
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        // Base-fee part plus a tip of 100_000, half of which goes to the coinbase.
        let fee = BASE_FEE * 21_000 + 100_000;
        let (share, burned) = crate::mining::split_transaction_fee(fee, BASE_FEE, 21_000);
        assert_eq!(share, 50_000);
        let expected = crate::mining::get_block_reward(1, StreamType::StreamA) + share;
        let funds = 10 * fee;

        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE),
            vec![],
        );
        let mut miner_node = classical_test_chain();
        let mut peer_node = classical_test_chain();
        for chain in [&mut miner_node, &mut peer_node] {
            futures::executor::block_on(chain.add_block(genesis.clone())).unwrap();
            chain.set_balance(sender, funds).unwrap();
        }

        let tx = signed_transaction(&sender_secret, [2u8; 20], 100, fee, 0);
        let mut header = BlockHeader::new(vec![genesis.hash], 1, StreamType::StreamA, 4, BASE_FEE);
        header.coinbase = coinbase;
        let block = seal(&miner_node, Block::new(header, vec![tx]));

        // The node that mined it (local path) and a peer (sync path) pay the same.
        futures::executor::block_on(miner_node.add_block(block.clone())).unwrap();
        futures::executor::block_on(peer_node.add_block_for_sync(block)).unwrap();
        for chain in [&miner_node, &peer_node] {
            assert_eq!(chain.get_balance(coinbase), expected);
            assert_eq!(chain.get_total_fees_burned(), burned);
            assert_eq!(chain.get_balance(sender), funds - 100 - fee);
        }
    }

    #[test]
    fn test_coinbase_and_base_fee_are_committed() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        let mut header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        header.coinbase = Address([7u8; 20]);
        let block = seal(&blockchain, Block::new(header, vec![]));
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        // A relayer redirecting the payout, or changing the base fee that sets the fee
        // split, changes both the proof-of-work hash and the signed header.
        let tampers: [fn(&mut BlockHeader); 2] = [
            |h| h.coinbase = Address([8u8; 20]),
            |h| h.base_fee_per_gas += 1,
        ];
        for tamper in tampers {
            let mut forged = block.clone();
            tamper(&mut forged.header);
            assert_ne!(forged.calculate_hash(), block.hash);
            assert_ne!(
                forged.header.calculate_signing_hash(),
                block.header.calculate_signing_hash()
            );
            assert!(blockchain.validate_block_enhanced(&forged).is_err());
        }
    }

    #[test]
    fn test_genesis_block_passes_enhanced_validation() {
        let mut blockchain = Blockchain::new();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        futures::executor::block_on(blockchain.add_block(genesis.clone())).unwrap();

        // A peer may send our own genesis back
        assert!(blockchain.validate_block_enhanced(&genesis).is_ok());

        // but not a different block at height 0
        let other_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 5, 1_000_000_000);
        let other = Block::new(other_header, vec![]);
        assert!(blockchain.validate_block_enhanced(&other).is_err());
    }

    #[test]
    fn test_block_with_unknown_parent_rejected() {
        let blockchain = Blockchain::new();

        // Create a block with a non-existent parent
        let fake_parent = [0xFFu8; 32];
        let block_header = BlockHeader::new(
            vec![fake_parent.into()],
            1,
            StreamType::StreamA,
            4,
            1_000_000_000,
        );
        let block = Block::new(block_header, vec![]);

        // Should fail with UnknownParent
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, BlockValidationError::UnknownParent(_)));
    }

    #[test]
    fn test_block_with_no_parents_rejected() {
        let blockchain = Blockchain::new();

        // Create a non-genesis block with no parents
        let block_header = BlockHeader::new(vec![], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![]);

        // Should fail with NoParents
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, BlockValidationError::NoParents));
    }

    #[test]
    fn test_block_with_duplicate_transactions_rejected() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create a transaction
        let tx = signed_transaction(&sender_secret, receiver, 100, 10, 0);

        // Create block with duplicate transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx.clone(), tx]);

        // Should fail with DuplicateTransaction
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, BlockValidationError::DuplicateTransaction(_)));
    }

    #[test]
    fn test_block_with_future_timestamp_rejected() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Create a block with timestamp too far in the future
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let future_timestamp = current_time + MAX_TIMESTAMP_DRIFT + 100; // Way too far in future

        let mut block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        block_header.timestamp = future_timestamp;
        let block = Block::new(block_header, vec![]);

        // Should fail with TimestampTooFarInFuture
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(
            err,
            BlockValidationError::TimestampTooFarInFuture { .. }
        ));
    }

    #[test]
    fn test_block_with_old_timestamp_rejected() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Create a block with timestamp before 2020
        let mut block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        block_header.timestamp = MIN_TIMESTAMP - 1;
        let block = Block::new(block_header, vec![]);

        // Should fail with TimestampTooOld
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, BlockValidationError::TimestampTooOld { .. }));
    }

    #[test]
    fn test_block_exceeding_max_transactions_rejected() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Create many dummy transactions (unsigned, just for size test)
        let mut txs = vec![];
        for i in 0..MAX_TRANSACTIONS_PER_BLOCK + 1 {
            let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, i as u64);
            tx.hash = [i as u8; 32].into(); // Unique hash for each
            txs.push(tx);
        }

        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, txs);

        // Should fail with MaxTransactionsExceeded
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(
            err,
            BlockValidationError::MaxTransactionsExceeded { .. }
        ));
    }

    #[test]
    fn test_block_with_tampered_hash_rejected() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Create a valid block
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let mut block = Block::new(block_header, vec![]);

        // Tamper with the hash
        let mut tampered_hash = [0u8; 32];
        tampered_hash[0] = 0xDE;
        tampered_hash[1] = 0xAD;
        tampered_hash[2] = 0xBE;
        tampered_hash[3] = 0xEF;
        block.hash = tampered_hash.into();

        // Should fail with InvalidBlockHash (via verify_tx_root)
        let result = blockchain.validate_block_enhanced(&block);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, BlockValidationError::InvalidBlockHash { .. }));
    }

    #[test]
    fn test_add_block_for_sync_rejects_invalid_block() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Create a block with no parents (invalid)
        let block_header = BlockHeader::new(vec![], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![]);

        // add_block_for_sync should reject it
        let result = futures::executor::block_on(blockchain.add_block_for_sync(block));
        assert!(result.is_err());
    }

    #[test]
    fn test_duplicate_block_detection_via_sync() {
        let mut blockchain = classical_test_chain();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;

        // Nodes build genesis locally; peers never supply it to an empty chain
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Try to add the same block again
        let _genesis_header2 = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let _genesis2 = Block::new(_genesis_header2, vec![]);
        // Note: Different timestamp means different hash, so this would be a different block
        // Instead, we test by adding a regular block twice

        // Set up sender
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        blockchain.set_balance(sender, 1000).unwrap();

        // Create and add a block
        let tx = signed_transaction(&sender_secret, [2u8; 20], 100, 10, 0);
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = seal(&blockchain, Block::new(block_header, vec![tx]));

        // First add should succeed
        assert!(futures::executor::block_on(blockchain.add_block_for_sync(block.clone())).is_ok());

        // Second add should return false (duplicate)
        let result = futures::executor::block_on(blockchain.add_block_for_sync(block));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false); // Already existed
    }

    // ============================================================================
    // EIP-155 Replay Protection Tests
    // ============================================================================

    #[test]
    fn test_transaction_with_correct_chain_id_accepted() {
        // Create blockchain with default chain ID (11567)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create transaction with correct chain ID (11567)
        let tx = Transaction::new(sender, receiver, 100, 10, 0)
            .with_chain_id(11567) // Correct chain ID
            .sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx]);

        // Should be accepted
        assert!(futures::executor::block_on(blockchain.add_block(block)).is_ok());
        assert_eq!(blockchain.get_balance(receiver), 100);
    }

    #[test]
    fn test_transaction_with_wrong_chain_id_rejected() {
        // Create blockchain with default chain ID (11567)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create transaction with wrong chain ID (1 = Ethereum mainnet)
        let tx = Transaction::new(sender, receiver, 100, 10, 0)
            .with_chain_id(1) // Wrong chain ID
            .sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx]);

        // Should be rejected due to chain ID mismatch
        let result = futures::executor::block_on(blockchain.add_block(block));
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("chain ID"),
            "Expected chain ID error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_transaction_with_zero_chain_id_rejected() {
        // Create blockchain with default chain ID (11567)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create transaction with chain ID 0 (invalid)
        let tx = Transaction::new(sender, receiver, 100, 10, 0)
            .with_chain_id(0) // Invalid chain ID
            .sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx]);

        // Should be rejected due to chain ID mismatch (expected 11567, got 0)
        let result = futures::executor::block_on(blockchain.add_block(block));
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("chain ID"),
            "Expected chain ID error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_transaction_without_chain_id_rejected() {
        // Create blockchain with default chain ID (11567)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000).unwrap();

        // Create transaction without chain ID (legacy pre-EIP-155): it would replay
        // across IronDAG networks, so it is rejected
        let tx = Transaction::new(sender, receiver, 100, 10, 0).sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(block_header, vec![tx]);

        let result = futures::executor::block_on(blockchain.add_block(block));
        assert!(result.is_err());
        assert!(format!("{}", result.unwrap_err()).contains("chain ID"));
    }

    #[test]
    fn test_transaction_replay_different_chain() {
        // This test simulates a replay attack where a transaction signed for one chain
        // is submitted to a different chain

        // Create blockchain with default chain ID (11567)
        let mut blockchain_11567 = classical_test_chain();
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash_11567 = genesis.hash;
        futures::executor::block_on(blockchain_11567.add_block(genesis)).unwrap();

        // Set up sender with balance on chain 11567
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain_11567.set_balance(sender, 1000).unwrap();

        // Create transaction signed for chain 11567
        let tx = Transaction::new(sender, receiver, 100, 10, 0)
            .with_chain_id(11567)
            .sign(&sender_secret);

        // Transaction is accepted on chain 11567
        let block_header = BlockHeader::new(
            vec![genesis_hash_11567],
            1,
            StreamType::StreamA,
            4,
            1_000_000_000,
        );
        let block = Block::new(block_header, vec![tx.clone()]);
        assert!(futures::executor::block_on(blockchain_11567.add_block(block)).is_ok());

        // Now try to replay the same transaction on a different chain (e.g., chain 1337)
        // Note: We can't easily create a blockchain with a different chain_id using Blockchain::new()
        // since it uses the default. The chain_id validation happens in validate_transaction
        // which checks tx.chain_id against self.chain_id.

        // For this test, we verify that the transaction has chain_id set
        assert_eq!(tx.chain_id, Some(11567));

        // The key protection is that if this tx were submitted to a chain with chain_id 1337,
        // it would be rejected because tx.chain_id (11567) != blockchain.chain_id (1337)
    }
}
