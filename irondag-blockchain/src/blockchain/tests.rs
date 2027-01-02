//! Unit tests for blockchain module

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use crate::blockchain::{Block, BlockHeader, Blockchain, Transaction};

    /// Seconds since the Unix epoch.
    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
    use crate::types::{Address, StreamType};
    use ed25519_dalek::SigningKey;

    /// Lowest fee a 21,000-gas transaction can pay: the minimum base fee for its gas.
    const MIN_FEE: u128 = 21_000 * crate::blockchain::MIN_BASE_FEE_PER_GAS;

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
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign(secret_key)
    }

    /// Commit the work `chain` derives for the block's parents, stream and difficulty
    /// (Fork 1), then rehash. A block built by hand needs it to be accepted; the miner
    /// sets it in its template.
    fn with_work(chain: &Blockchain, mut block: Block) -> Block {
        block.header.cumulative_work = chain
            .expected_cumulative_work(
                &block.header.parent_hashes,
                block.header.stream_type,
                block.header.difficulty,
            )
            .expect("parents known");
        block.hash = block.calculate_hash();
        block
    }

    /// Make a block acceptable to peer validation: set the consensus difficulty for its
    /// parents, the work that follows from it and the state root (H-2) when the
    /// chain knows it, mine a nonce that meets the difficulty, then add the miner's
    /// ML-DSA-65 signature.
    fn seal(chain: &Blockchain, mut block: Block) -> Block {
        block.header.difficulty = chain
            .expected_difficulty(&block.header.parent_hashes, block.header.stream_type)
            .expect("parents known");
        if let Some(root) = chain.expected_state_root(&block.header.parent_hashes) {
            block.header.state_root = root;
        }
        mine_and_sign(with_work(chain, block))
    }

    /// Mine a nonce that meets the header's difficulty, then sign the header with a
    /// new ML-DSA-87 key. The header's other fields are taken as they are.
    fn mine_and_sign(mut block: Block) -> Block {
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        block.header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
        loop {
            block.hash = block.calculate_hash();
            if crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
                break;
            }
            block.header.nonce += 1;
        }
        let (purpose, message) = block.miner_signed_message();
        let sig = miner.sign(purpose, &message).expect("ML-DSA signing");
        block.header.pq_signature = Some(sig);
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

        assert!(futures::executor::block_on(blockchain.add_block_unchecked(genesis)).is_ok());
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
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create transaction
        let tx = signed_transaction(&sender_secret, receiver, 100, MIN_FEE, 0);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(block_header, vec![tx]));

        assert!(futures::executor::block_on(blockchain.add_block_unchecked(block)).is_ok());
        assert_eq!(blockchain.get_balance(sender), 900); // 1000 + MIN_FEE - 100 - MIN_FEE
        assert_eq!(blockchain.get_balance(receiver), 100);
        assert_eq!(blockchain.get_nonce(sender), 1);
    }

    #[test]
    fn test_insufficient_balance() {
        let mut blockchain = Blockchain::new();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let sender = [1u8; 20];
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 50).unwrap(); // Not enough for value + fee

        let tx = Transaction::new(sender, receiver, 100, MIN_FEE, 0);
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(block_header, vec![tx]));

        assert!(futures::executor::block_on(blockchain.add_block_unchecked(block)).is_err());
    }

    #[test]
    fn test_invalid_nonce() {
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // First transaction with nonce 0
        let tx1 = signed_transaction(&sender_secret, receiver, 100, MIN_FEE, 0);
        let block1_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block1 = with_work(&blockchain, Block::new(block1_header, vec![tx1]));
        futures::executor::block_on(blockchain.add_block_unchecked(block1)).unwrap();

        // Second transaction with nonce 0: it does not apply. Since D3b-1 it is
        // skipped and the block is kept.
        let tx2 = signed_transaction(&sender_secret, receiver, 100, MIN_FEE, 0);
        let block2_header =
            BlockHeader::new(vec![genesis_hash], 2, StreamType::StreamA, 4, 1_000_000_000);
        let block2 = with_work(&blockchain, Block::new(block2_header, vec![tx2]));
        let block2_hash = block2.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(block2)).unwrap();
        assert!(blockchain.has_block_hash(&block2_hash));
        assert_eq!(blockchain.get_nonce(sender), 1);
        assert_eq!(blockchain.get_balance(Address(receiver)), 100);
        assert_eq!(blockchain.get_balance(sender), 1000 - 100);
    }

    #[test]
    fn test_duplicate_block() {
        let mut blockchain = Blockchain::new();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let _genesis_hash = genesis.hash;

        futures::executor::block_on(blockchain.add_block_unchecked(genesis.clone())).unwrap();

        // Try to add same block again
        assert!(futures::executor::block_on(blockchain.add_block_unchecked(genesis)).is_err());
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

    use crate::blockchain::{
        MAX_BLOCK_SIZE, MAX_TIMESTAMP_DRIFT, MAX_TRANSACTIONS_PER_BLOCK, MIN_TIMESTAMP,
    };
    use crate::error::BlockValidationError;

    #[test]
    fn test_valid_block_passes_enhanced_validation() {
        let mut blockchain = classical_test_chain();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create a valid block with transaction
        let tx = signed_transaction(&sender_secret, receiver, 100, MIN_FEE, 0);
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = seal(&blockchain, Block::new(block_header, vec![tx]));

        // Valid block should pass enhanced validation
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        // And should be addable via add_block_for_sync
        assert!(futures::executor::block_on(blockchain.add_block_for_sync(block)).is_ok());
    }

    /// Block added through the unchecked test path with a chosen timestamp (no PoW needed there).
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
        let block = with_work(chain, Block::new(header, vec![]));
        let hash = block.hash;
        futures::executor::block_on(chain.add_block_unchecked(block)).unwrap();
        hash
    }

    /// L-1: the local path refuses every block the peer path refuses. A node used
    /// to accept a block of its own (stale difficulty, say) that every peer refused,
    /// and so forked itself off the network.
    #[test]
    fn test_local_path_refuses_what_the_peer_path_refuses() {
        use crate::error::BlockchainError;

        let mut chain = Blockchain::new();
        let now = now_secs();
        let mut genesis_header =
            BlockHeader::new(vec![], 0, StreamType::StreamA, 512, 1_000_000_000);
        genesis_header.timestamp = now - 100;
        let genesis = Block::new(genesis_header, vec![]);
        let g = genesis.hash;
        // Genesis needs no work or signature: each node builds its own.
        futures::executor::block_on(chain.add_block(genesis)).unwrap();

        // A Stream A block on `parent` with the base fee its ancestry sets.
        fn child(chain: &Blockchain, parent: crate::types::Hash, number: u64) -> Block {
            let base_fee = chain
                .expected_base_fee(&[parent], StreamType::StreamA)
                .expect("parent known");
            Block::new(
                BlockHeader::new(vec![parent], number, StreamType::StreamA, 0, base_fee),
                vec![],
            )
        }
        let floor = crate::pow::initial_difficulty(StreamType::StreamA);

        // Each block is valid except for one field, with work and a signature for it.
        let mut wrong_difficulty = child(&chain, g, 1);
        wrong_difficulty.header.difficulty = floor * 2;
        let wrong_difficulty = mine_and_sign(with_work(&chain, wrong_difficulty));

        let mut unsigned = seal(&chain, child(&chain, g, 1));
        unsigned.header.pq_signature = None;

        let wrong_number = seal(&chain, child(&chain, g, 5));

        let mut wrong_base_fee = child(&chain, g, 1);
        wrong_base_fee.header.base_fee_per_gas += 1;
        let wrong_base_fee = seal(&chain, wrong_base_fee);

        type Expect = fn(&BlockValidationError) -> bool;
        let cases: [(&str, Block, Expect); 4] = [
            ("difficulty", wrong_difficulty, |e| {
                matches!(e, BlockValidationError::UnexpectedDifficulty { .. })
            }),
            ("miner signature", unsigned, |e| {
                matches!(e, BlockValidationError::InvalidMinerSignature(_))
            }),
            ("block number", wrong_number, |e| {
                matches!(e, BlockValidationError::InvalidBlockNumber { .. })
            }),
            ("base fee", wrong_base_fee, |e| {
                matches!(e, BlockValidationError::UnexpectedBaseFee { .. })
            }),
        ];
        for (what, block, expected) in cases {
            let peer_error = chain.validate_block_enhanced(&block).expect_err(what);
            assert!(expected(&peer_error), "{what}: {peer_error:?}");
            let peer_error = peer_error.to_string();
            match futures::executor::block_on(chain.add_block(block.clone())) {
                Err(BlockchainError::Validation(local_error)) => {
                    assert_eq!(local_error, peer_error, "{what}")
                }
                other => panic!("{what}: the local path returned {other:?}"),
            }
            assert!(
                futures::executor::block_on(chain.add_block_for_sync(block)).is_err(),
                "{what}"
            );
        }
        assert_eq!(chain.latest_block_number(), 0);

        // A valid block goes in by either local entry: full checks, or the miner's
        // pre-check off the lock followed by the rest under it.
        let a1 = seal(&chain, child(&chain, g, 1));
        let a1_hash = a1.hash;
        futures::executor::block_on(chain.add_block(a1)).unwrap();
        let a2 = seal(&chain, child(&chain, a1_hash, 2));
        let checked = Blockchain::check_block(a2, &Default::default()).expect("valid block");
        futures::executor::block_on(chain.add_block_pre_verified(checked)).unwrap();
        assert_eq!(chain.latest_block_number(), 2);
    }

    #[test]
    fn test_difficulty_is_fixed_by_ancestry() {
        let mut blockchain = Blockchain::new();
        let now = now_secs();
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
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        easy.header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
        loop {
            easy.hash = easy.calculate_hash();
            if crate::pow::meets_difficulty(&easy.hash, 512) {
                break;
            }
            easy.header.nonce += 1;
        }
        easy.header.pq_signature = Some(
            miner
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &easy.header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );
        assert_eq!(
            blockchain.validate_block_enhanced(&easy),
            Err(BlockValidationError::UnexpectedDifficulty {
                declared: 512,
                expected: 5_120
            })
        );
    }

    /// Put a block in memory without any check; its number is its parents' plus one.
    /// Its hash is a Stream A one in either stream: Argon2d takes too long for
    /// thousands of blocks.
    fn push_block(
        chain: &Blockchain,
        parents: Vec<crate::types::Hash>,
        stream: StreamType,
        difficulty: u64,
        base_fee: u128,
        timestamp: u64,
    ) -> crate::types::Hash {
        let number = chain.expected_block_number(&parents).unwrap_or(0);
        let mut header =
            BlockHeader::new(parents, number, StreamType::StreamA, difficulty, base_fee);
        header.timestamp = timestamp;
        let mut block = Block::new(header, vec![]);
        block.header.stream_type = stream;
        let hash = block.hash;
        chain.blocks_write().push(block);
        hash
    }

    /// The newest blocks of a stream, found step by step, are those a scan of the
    /// whole past finds, however the blocks branch and however long a stream is quiet.
    #[test]
    fn test_newest_of_stream_matches_a_scan_of_the_past() {
        use crate::types::Hash;
        use rand::{rngs::StdRng, Rng, SeedableRng};
        use std::collections::HashSet;

        const WINDOW: usize = crate::pow::DAA_WINDOW + 1;
        let check = |chain: &Blockchain, parents: &[Hash]| {
            let data = chain.blocks_read();
            let mut past: HashSet<Hash> = HashSet::new();
            let mut stack = parents.to_vec();
            while let Some(hash) = stack.pop() {
                if past.insert(hash) {
                    let block = &data.blocks[data.block_by_hash[&hash]];
                    stack.extend(&block.header.parent_hashes);
                }
            }
            for stream in [StreamType::StreamA, StreamType::StreamB] {
                let mut expected: Vec<(u64, Hash)> = past
                    .iter()
                    .map(|hash| &data.blocks[data.block_by_hash[hash]])
                    .filter(|b| b.header.stream_type == stream && b.header.block_number > 0)
                    .map(|b| (b.header.block_number, b.hash))
                    .collect();
                expected.sort_unstable_by(|a, b| b.cmp(a));
                for count in [1, WINDOW] {
                    let newest = data.newest_of_stream(parents, stream, count).unwrap();
                    let got: Vec<(u64, Hash)> = newest
                        .iter()
                        .map(|&idx| &data.blocks[idx])
                        .map(|b| (b.header.block_number, b.hash))
                        .collect();
                    assert_eq!(got, expected[..count.min(expected.len())]);
                }
            }
        };

        for seed in 0..4 {
            let mut rng = StdRng::seed_from_u64(seed);
            let chain = Blockchain::new();
            let mut hashes = vec![push_block(&chain, vec![], StreamType::StreamA, 1, 0, 1)];
            for i in 1..900 {
                // Stretches of both streams, then of one, then of the other.
                let share_of_a = [0.4, 0.0, 0.4, 1.0, 0.02][i / 180];
                let stream = if rng.gen_bool(share_of_a) {
                    StreamType::StreamA
                } else {
                    StreamType::StreamB
                };
                let mut parents = Vec::new();
                for _ in 0..rng.gen_range(1..=4) {
                    let reach = if rng.gen_bool(0.05) { 200 } else { 8 };
                    let back = rng.gen_range(1..=reach.min(hashes.len()));
                    let parent = hashes[hashes.len() - back];
                    if !parents.contains(&parent) {
                        parents.push(parent);
                    }
                }
                if i % 7 == 0 {
                    check(&chain, &parents);
                }
                // `i` in the timestamp keeps every hash different.
                hashes.push(push_block(&chain, parents, stream, 1, 0, i as u64));
            }
        }

        // More parallel blocks than a window holds, merged by the other stream.
        let chain = Blockchain::new();
        let genesis = push_block(&chain, vec![], StreamType::StreamA, 1, 0, 1);
        let mut level: Vec<Hash> = (0..100)
            .map(|i| push_block(&chain, vec![genesis], StreamType::StreamA, 1, 0, i))
            .collect();
        while level.len() > 1 {
            level = level
                .chunks(10)
                .map(|c| push_block(&chain, c.to_vec(), StreamType::StreamB, 1, 0, 1))
                .collect();
        }
        check(&chain, &level);

        // Every step needs its block: an unknown parent has no answer.
        let data = chain.blocks_read();
        let unknown = [Hash([9u8; 32])];
        assert_eq!(
            data.newest_of_stream(&unknown, StreamType::StreamA, 1),
            None
        );
    }

    /// DAA-5 and FEE-1: from Fork 5 on, a stream that had no block for a while keeps
    /// its difficulty, which eases with the time, and its base fee. Below the fork
    /// both start again from the floor once 488 other blocks have passed.
    #[test]
    fn test_fork5_difficulty_of_a_quiet_stream() {
        use crate::blockchain::MIN_BASE_FEE_PER_GAS;
        use crate::consensus::forks::ForkSchedule;
        use StreamType::{StreamA, StreamB};
        const D: u64 = 1_000_000;
        const START: u64 = 1_700_000_000;

        // 70 Stream A blocks on target, then `quiet` Stream B blocks over `seconds`.
        let quiet_chain = |quiet: u64, seconds: u64| {
            let chain = Blockchain::new();
            let mut tip = push_block(&chain, vec![], StreamA, 512, MIN_BASE_FEE_PER_GAS, START);
            let fee = 2 * MIN_BASE_FEE_PER_GAS;
            for i in 1..=70 {
                tip = push_block(&chain, vec![tip], StreamA, D, fee, START + 10 * i);
            }
            for i in 1..=quiet {
                let time = START + 700 + i * seconds / quiet;
                tip = push_block(&chain, vec![tip], StreamB, 32, MIN_BASE_FEE_PER_GAS, time);
            }
            (chain, tip, 70 + quiet + 1)
        };
        let fork_at = |height| ForkSchedule::for_chain(1, Some(height), None, None).unwrap();
        let next_a = |chain: &Blockchain, tip| {
            (
                chain.expected_difficulty(&[tip], StreamA).unwrap(),
                chain.expected_base_fee(&[tip], StreamA).unwrap(),
            )
        };

        // 600 blocks in 200 seconds: many numbers, little time. The fork's own
        // height is the first number under the new rule.
        let (mut chain, tip, number) = quiet_chain(600, 200);
        assert_eq!(next_a(&chain, tip), (512, MIN_BASE_FEE_PER_GAS));
        chain.set_forks(fork_at(number + 1));
        assert_eq!(next_a(&chain, tip), (512, MIN_BASE_FEE_PER_GAS));
        chain.set_forks(fork_at(number));
        assert_eq!(next_a(&chain, tip), (D, MIN_BASE_FEE_PER_GAS * 7 / 4));
        // The busy stream is not eased.
        let busy = chain.expected_difficulty(&[tip], StreamB).unwrap();
        assert!(busy > 32, "{busy}");

        // One block a second: the median time past is 5 s behind the tip, so after
        // 345 s the stream was quiet for 340 s, two halvings past the 300 s.
        for (seconds, expected) in [(305, D), (325, D / 2), (345, D / 4), (335, D * 3 / 8)] {
            let (mut chain, tip, _) = quiet_chain(seconds, seconds);
            chain.set_forks(fork_at(1));
            assert_eq!(
                chain.expected_difficulty(&[tip], StreamA),
                Some(expected),
                "{seconds} s"
            );
        }

        // The window is 61 blocks long. With 61 in all, the 50 s between the first two
        // count: 600 D * 61 / (2 * (18,300 + 40)). One block later they do not.
        for (blocks, expected) in [(61, 997_818), (62, D)] {
            let mut chain = Blockchain::new();
            chain.set_forks(fork_at(1));
            let fee = MIN_BASE_FEE_PER_GAS;
            let mut tip = push_block(&chain, vec![], StreamA, 512, fee, START);
            for i in 1..=blocks {
                let time = START + 10 * i + if i > 1 { 40 } else { 0 };
                tip = push_block(&chain, vec![tip], StreamA, D, fee, time);
            }
            assert_eq!(next_a(&chain, tip).0, expected, "{blocks} blocks");
        }

        // No block of a stream in the past yet: the floor.
        let chain = {
            let mut chain = Blockchain::new();
            chain.set_forks(fork_at(1));
            chain
        };
        let genesis = push_block(&chain, vec![], StreamA, 512, MIN_BASE_FEE_PER_GAS, START);
        assert_eq!(next_a(&chain, genesis), (512, MIN_BASE_FEE_PER_GAS));

        // A block stamped 10 s before its parent: the average takes the two in order
        // of time (5000 over 10 s), the base fee follows the higher number.
        let fee = MIN_BASE_FEE_PER_GAS;
        let first = push_block(&chain, vec![genesis], StreamA, 5_000, 8 * fee, START + 100);
        let second = push_block(&chain, vec![first], StreamA, 7_000, 16 * fee, START + 90);
        assert_eq!(next_a(&chain, second), (5_000, 14 * fee));
    }

    #[test]
    fn test_unknown_parent_cannot_skip_consensus_rules() {
        let mut blockchain = Blockchain::new();
        let now = now_secs();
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
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        block.header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
        block.hash = block.calculate_hash();
        block.header.pq_signature = Some(
            miner
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );

        assert_eq!(
            blockchain.validate_block_enhanced(&block),
            Err(BlockValidationError::UnknownParent(hex::encode(unknown)))
        );
        assert!(futures::executor::block_on(blockchain.add_block_for_sync(block)).is_err());
    }

    /// A block's number is its highest parent's number plus one, so every node derives
    /// the same number for it. Numbers used to come from each miner's own counter, which
    /// ran ahead of the parents after branch switches; peers then refused that miner's
    /// blocks for good and the network split (3-node run on 2026-12-05).
    #[test]
    fn test_block_number_is_highest_parent_plus_one() {
        let mut blockchain = Blockchain::new();
        let now = now_secs();
        let g = local_block(&mut blockchain, vec![], 0, StreamType::StreamA, now - 100);
        let a1 = local_block(&mut blockchain, vec![g], 1, StreamType::StreamA, now - 50);
        let a2 = local_block(&mut blockchain, vec![a1], 2, StreamType::StreamA, now - 49);
        let b1 = local_block(&mut blockchain, vec![g], 1, StreamType::StreamB, now - 48);
        let unknown = crate::types::Hash([9u8; 32]);

        assert_eq!(blockchain.expected_block_number(&[a2, b1]), Some(3));
        assert_eq!(blockchain.expected_block_number(&[b1]), Some(2));
        assert_eq!(blockchain.expected_block_number(&[a2, unknown]), None);
        assert_eq!(blockchain.expected_block_number(&[]), None);

        let numbered = |n| {
            Block::new(
                BlockHeader::new(vec![a2, b1], n, StreamType::StreamA, 1, 1_000_000_000),
                vec![],
            )
        };
        assert_eq!(blockchain.validate_block_number(&numbered(3)), Ok(()));
        // 4 and 40 were accepted before (any number up to 50 above the highest parent).
        for n in [2, 4, 40] {
            assert_eq!(
                blockchain.validate_block_number(&numbered(n)),
                Err(BlockValidationError::InvalidBlockNumber {
                    block_number: n,
                    expected: 3
                })
            );
        }
    }

    #[test]
    fn test_median_time_past_follows_ancestry() {
        let mut blockchain = Blockchain::new();
        let base = now_secs() - 1_000;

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
        let early = with_work(&blockchain, child(base + 49));
        assert!(futures::executor::block_on(blockchain.add_block_unchecked(early)).is_err());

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
        let on_time = with_work(&blockchain, child(base + 50));
        assert!(futures::executor::block_on(blockchain.add_block_unchecked(on_time)).is_ok());
    }

    /// Roadmap 1.7: an EIP-1559 max fee per gas below the base fee is refused, and
    /// the effective gas price is the lowest of fee over gas limit, max fee, and
    /// base fee plus priority fee.
    #[test]
    fn test_effective_gas_price_and_max_fee_rule() {
        use crate::blockchain::covers_base_fee;
        use crate::mining::effective_gas_price;
        let mut tx = Transaction::new(Address([1u8; 20]), Address([2u8; 20]), 0, 21_000 * 300, 0);
        assert!(covers_base_fee(&tx, 100));
        assert_eq!(effective_gas_price(&tx, 100), 300);
        tx.max_fee_per_gas = Some(99);
        assert!(!covers_base_fee(&tx, 100));
        tx.max_fee_per_gas = Some(250);
        assert!(covers_base_fee(&tx, 100));
        // No priority fee: the base fee.
        assert_eq!(effective_gas_price(&tx, 100), 100);
        tx.max_priority_fee_per_gas = Some(120);
        assert_eq!(effective_gas_price(&tx, 100), 220);
        // Capped by the max fee, then by fee over gas limit.
        tx.max_priority_fee_per_gas = Some(1_000);
        assert_eq!(effective_gas_price(&tx, 100), 250);
        tx.max_fee_per_gas = Some(1_000);
        assert_eq!(effective_gas_price(&tx, 100), 300);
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
        // Base fee plus a tip of 10 per gas (210,000), half of which goes to the
        // coinbase. A 21,000-gas transfer is charged its whole fee.
        let fee = (BASE_FEE + 10) * 21_000;
        let (share, burned) = crate::mining::split_transaction_fee(fee, BASE_FEE, 21_000);
        assert_eq!(share, 105_000);
        let expected = crate::mining::get_block_reward(1, StreamType::StreamA) + share;
        let funds = 10 * fee;

        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE),
            vec![],
        );
        let mut miner_node = classical_test_chain();
        let mut peer_node = classical_test_chain();
        for chain in [&mut miner_node, &mut peer_node] {
            futures::executor::block_on(chain.add_block_unchecked(genesis.clone())).unwrap();
            chain.set_balance(sender, funds).unwrap();
        }

        let tx = signed_transaction(&sender_secret, [2u8; 20], 100, fee, 0);
        let mut header = BlockHeader::new(vec![genesis.hash], 1, StreamType::StreamA, 4, BASE_FEE);
        header.coinbase = coinbase;
        let block = seal(&miner_node, Block::new(header, vec![tx]));

        // The node that mined it (local path) and a peer (sync path) pay the same.
        futures::executor::block_on(miner_node.add_block_unchecked(block.clone())).unwrap();
        futures::executor::block_on(peer_node.add_block_for_sync(block)).unwrap();
        for chain in [&miner_node, &peer_node] {
            assert_eq!(chain.get_balance(coinbase), expected);
            assert_eq!(chain.get_total_fees_burned(), burned);
            assert_eq!(chain.get_balance(sender), funds - 100 - fee);
        }
    }

    /// Fork 3: k + 1 parallel blocks, merged in two steps, make one red. Its transaction applies, but it
    /// mints nothing: no reward, and its coinbase share of fees is burned. Every
    /// other block is paid as before, and the supply adds up.
    #[test]
    fn test_red_block_applies_its_transactions_and_mints_nothing() {
        use crate::blockchain::MIN_BASE_FEE_PER_GAS as BASE_FEE;
        use crate::consensus::kcluster::KCLUSTER_K;
        use crate::types::Hash;

        let t0 = now_secs() - 10_000;
        let mut chain = classical_test_chain();
        let mut genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE);
        genesis_header.timestamp = t0;
        let genesis = Block::new(genesis_header, vec![]);
        futures::executor::block_on(chain.add_block_unchecked(genesis.clone())).unwrap();

        let fee = (BASE_FEE + 10) * 21_000;
        let (share, burn) = crate::mining::split_transaction_fee(fee, BASE_FEE, 21_000);
        let add = |chain: &mut Blockchain, parents: Vec<Hash>, n: u64, t: u64, i: u8, txs| {
            let mut header = BlockHeader::new(parents, n, StreamType::StreamA, 4, BASE_FEE);
            header.timestamp = t;
            header.coinbase = Address([100 + i; 20]);
            let block = with_work(chain, Block::new(header, txs));
            let hash = block.hash;
            futures::executor::block_on(chain.add_block_unchecked(block)).unwrap();
            hash
        };

        // Parallel blocks on genesis, each paying one fee from its own sender, merged
        // by a chain of `merges` blocks of at most 10 parents: the first takes 10,
        // each later one the previous merge and up to 9 more. Every merge but the
        // last is in the anticone of the blocks merged after it, so with
        // k + 3 - merges parallel blocks the last of them sees k + 1 blues and is
        // the one red.
        let merges = (1usize..)
            .find(|&m| 10 + 9 * (m - 1) >= KCLUSTER_K + 3 - m)
            .unwrap();
        let count = KCLUSTER_K + 3 - merges;
        let mut parallel = Vec::new();
        for i in 0..count as u8 {
            let secret = [i + 1; 32];
            let sender = Transaction::derive_address_from_public_key(
                &SigningKey::from_bytes(&secret).verifying_key().to_bytes(),
            );
            chain.set_balance(sender, fee + 100).unwrap();
            let tx = signed_transaction(&secret, [9u8; 20], 100, fee, 0);
            parallel.push(add(&mut chain, vec![genesis.hash], 1, t0 + 10, i, vec![tx]));
        }
        let mut tip = add(&mut chain, parallel[..10].to_vec(), 2, t0 + 20, 50, vec![]);
        assert_eq!(parallel[10..].chunks(9).count(), merges - 1);
        for (j, group) in parallel[10..].chunks(9).enumerate() {
            let mut parents = vec![tip];
            parents.extend(group);
            let n = 3 + j as u64;
            tip = add(&mut chain, parents, n, t0 + 10 * n, 51 + j as u8, vec![]);
        }

        let red: Vec<Hash> = parallel
            .iter()
            .copied()
            .filter(|h| !chain.is_blue_block(h))
            .collect();
        assert_eq!(red.len(), 1, "exactly one red");
        let reward = crate::mining::get_block_reward(1, StreamType::StreamA);
        for (i, hash) in parallel.iter().enumerate() {
            let coinbase = Address([100 + i as u8; 20]);
            let expected = if red.contains(hash) {
                0
            } else {
                reward + share
            };
            assert_eq!(chain.get_balance(coinbase), expected, "block {i}");
        }
        // Every transaction applied, the red block's too.
        assert_eq!(chain.get_balance(Address([9u8; 20])), 100 * count as u128);
        // Burned: each fee's burn, plus the red block's coinbase share.
        assert_eq!(chain.get_total_fees_burned(), burn * count as u128 + share);
        // The red block's own work is not in the merging block's work.
        let with_red = chain
            .expected_cumulative_work(&[tip], StreamType::StreamA, 4)
            .unwrap();
        // Genesis, the parallel blocks, the merges and the new block, 4 each.
        let all = (count + merges + 2) as u128 * 4;
        assert_eq!(with_red, all - 4, "one red block's work is left out");
    }

    /// Emission hole: a private branch merged later would still be paid. Closed by the
    /// merge depth bound (D3c). A private branch forked from genesis cannot be merged
    /// once the honest chain is more than `MERGE_DEPTH` ahead, so it pays nothing. A
    /// branch forked within the depth still merges. From Fork 3 a branch forked more
    /// than k blocks back is red (more than k honest blocks in its anticone), so it
    /// merges but its blocks pay nothing either.
    #[test]
    fn test_old_private_branch_cannot_be_merged() {
        use crate::blockchain::MERGE_DEPTH;
        use crate::consensus::kcluster::KCLUSTER_K;
        use crate::types::Hash;
        // How far back the late branch forks: more than k honest blocks.
        let behind = KCLUSTER_K as u64 + 4;
        fn peer_block(
            chain: &mut Blockchain,
            parents: Vec<Hash>,
            number: u64,
            timestamp: u64,
            coinbase: Address,
        ) -> crate::error::BlockchainResult<Hash> {
            let mut header =
                BlockHeader::new(parents, number, StreamType::StreamA, 0, 1_000_000_000);
            header.timestamp = timestamp;
            header.coinbase = coinbase;
            let block = seal(chain, Block::new(header, vec![]));
            let hash = block.hash;
            futures::executor::block_on(chain.add_block_for_sync(block)).map(|_| hash)
        }

        let honest = Address([1u8; 20]);
        let attacker = Address([2u8; 20]);
        let late = Address([3u8; 20]);
        let t0 = now_secs() - 10_000;
        let mut chain = Blockchain::new();
        let genesis = local_block(&mut chain, vec![], 0, StreamType::StreamA, t0);

        // Honest chain: MERGE_DEPTH + behind blocks at the 10 s target (local, unsealed).
        let mut honest_chain = vec![genesis];
        for n in 1..=MERGE_DEPTH + behind {
            let parent = *honest_chain.last().unwrap();
            honest_chain.push(local_block(
                &mut chain,
                vec![parent],
                n,
                StreamType::StreamA,
                t0 + 10 * n,
            ));
        }
        let honest_tip = *honest_chain.last().unwrap();
        // Private branch from genesis: 10 blocks a minute apart, so its difficulty
        // stays at the floor. It has less work, so it does not become the best tip.
        let mut private_tip = genesis;
        for n in 1..=10 {
            private_tip =
                peer_block(&mut chain, vec![private_tip], n, t0 + 60 * n, attacker).unwrap();
        }

        // One block naming the honest tip and the private tip is refused.
        let merge_number = MERGE_DEPTH + behind + 1;
        let merge_time = t0 + 10 * merge_number;
        match peer_block(
            &mut chain,
            vec![honest_tip, private_tip],
            merge_number,
            merge_time,
            attacker,
        ) {
            Err(crate::error::BlockchainError::InvalidBlock(msg)) => {
                assert!(msg.contains("merge bounds"), "{}", msg)
            }
            other => panic!(
                "expected the merge bounds to refuse the block, got {:?}",
                other
            ),
        }
        assert_eq!(chain.get_balance(attacker), 0);

        // A branch forked `behind` blocks back, within the depth, still merges.
        let fork = MERGE_DEPTH as usize;
        let mut late_tip = honest_chain[fork];
        for i in 1..=3 {
            let n = MERGE_DEPTH + i;
            late_tip = peer_block(
                &mut chain,
                vec![late_tip],
                n,
                t0 + 10 * MERGE_DEPTH + 60 * i,
                late,
            )
            .unwrap();
        }
        assert_eq!(chain.get_balance(late), 0);
        let merge = peer_block(
            &mut chain,
            vec![honest_tip, late_tip],
            merge_number,
            merge_time,
            honest,
        )
        .unwrap();
        // Merged, but red: each late block has the `behind` honest blocks after the
        // fork in its anticone, more than k, so it mints nothing.
        assert_eq!(chain.ranked_tips(1), vec![merge]);
        assert!(!chain.is_blue_block(&late_tip));
        assert_eq!(chain.get_balance(late), 0);
    }

    /// SEC-01: the transactions of one block may declare at most MAX_BLOCK_GAS in
    /// total. A block over it is refused before any transaction is verified or run.
    #[test]
    fn test_block_gas_limit() {
        use crate::blockchain::{MAX_BLOCK_GAS, MIN_BASE_FEE_PER_GAS as BASE_FEE};
        use crate::error::BlockchainError;
        let secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&secret).verifying_key().to_bytes(),
        );
        let fee = |gas: u64| BASE_FEE * u128::from(gas);
        let with_gas = |nonce: u64, gas: u64| {
            let mut tx = Transaction::new(sender, [2u8; 20], 1, fee(gas), nonce)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID);
            tx.gas_limit = gas;
            tx.hash = tx.calculate_hash();
            tx.sign(&secret)
        };
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE),
            vec![],
        );
        let mut chain = classical_test_chain();
        futures::executor::block_on(chain.add_block_unchecked(genesis.clone())).unwrap();
        let balance = 100_000_000_000_000_000u128;
        chain.set_balance(sender, balance).unwrap();
        let block = |txs| {
            Block::new(
                BlockHeader::new(vec![genesis.hash], 1, StreamType::StreamA, 4, BASE_FEE),
                txs,
            )
        };
        let half = MAX_BLOCK_GAS / 2;

        // One unit over the limit (unsigned transactions would do: nothing is verified).
        let over = with_work(
            &chain,
            block(vec![with_gas(0, half), with_gas(1, half + 1)]),
        );
        match futures::executor::block_on(chain.add_block_unchecked(over)) {
            Err(BlockchainError::InvalidBlock(msg)) => assert!(msg.contains("block limit")),
            other => panic!(
                "expected the block gas limit to refuse the block, got {:?}",
                other
            ),
        }
        assert_eq!(chain.get_balance(sender), balance);

        // Exactly at the limit: accepted and executed.
        let at = with_work(&chain, block(vec![with_gas(0, half), with_gas(1, half)]));
        futures::executor::block_on(chain.add_block_unchecked(at)).unwrap();
        // Each transfer is charged 21,000 gas at the base fee, not its gas limit.
        assert_eq!(chain.get_balance(sender), balance - 2 * (1 + fee(21_000)));
    }

    /// Multisig has no working path, so a signed transaction that carries multisig
    /// signatures is refused at the mempool and in blocks.
    #[test]
    fn test_multisig_transactions_are_refused() {
        use crate::blockchain::MIN_BASE_FEE_PER_GAS as BASE_FEE;
        let secret = [1u8; 32];
        let tx = signed_transaction(&secret, [2u8; 20], 1, MIN_FEE, 0)
            .with_multisig_signatures(vec![([3u8; 20].into(), vec![0; 64], vec![0; 32])]);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE),
            vec![],
        );
        let mut chain = classical_test_chain();
        futures::executor::block_on(chain.add_block_unchecked(genesis.clone())).unwrap();
        chain.set_balance(tx.from, 1_000_000 * MIN_FEE).unwrap();

        let err = chain.precheck_transaction(&tx).unwrap_err();
        assert!(err
            .to_string()
            .contains("multisig transactions are not supported"));

        let block = with_work(
            &chain,
            Block::new(
                BlockHeader::new(vec![genesis.hash], 1, StreamType::StreamA, 4, BASE_FEE),
                vec![tx],
            ),
        );
        assert!(futures::executor::block_on(chain.add_block_unchecked(block)).is_err());
    }

    /// The base fee is fixed by the block's past (EIP-1559 over the newest block of its
    /// stream, floor 1 gwei), and every transaction pays it for its declared gas.
    #[test]
    fn test_base_fee_rule() {
        use crate::blockchain::{MAX_BLOCK_GAS, MIN_BASE_FEE_PER_GAS};
        use crate::error::{BlockValidationError, BlockchainError};
        let secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&secret).verifying_key().to_bytes(),
        );
        let paying = |nonce: u64, gas: u64, fee: u128| {
            let mut tx = Transaction::new(sender, [2u8; 20], 1, fee, nonce)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID);
            tx.gas_limit = gas;
            tx.hash = tx.calculate_hash();
            tx.sign(&secret)
        };
        let mut chain = classical_test_chain();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, MIN_BASE_FEE_PER_GAS),
            vec![],
        );
        futures::executor::block_on(chain.add_block_unchecked(genesis.clone())).unwrap();
        chain
            .set_balance(sender, 100_000_000_000_000_000u128)
            .unwrap();

        // No block of the stream in the past yet: the floor.
        assert_eq!(
            chain.expected_base_fee(&[genesis.hash], StreamType::StreamA),
            Some(MIN_BASE_FEE_PER_GAS)
        );

        // A full block raises the next base fee by 12.5%.
        let half = MAX_BLOCK_GAS / 2;
        let half_fee = MIN_BASE_FEE_PER_GAS * u128::from(half);
        let full = with_work(
            &chain,
            Block::new(
                BlockHeader::new(
                    vec![genesis.hash],
                    1,
                    StreamType::StreamA,
                    4,
                    MIN_BASE_FEE_PER_GAS,
                ),
                vec![paying(0, half, half_fee), paying(1, half, half_fee)],
            ),
        );
        futures::executor::block_on(chain.add_block_unchecked(full.clone())).unwrap();
        let raised = 1_125_000_000u128;
        assert_eq!(
            chain.expected_base_fee(&[full.hash], StreamType::StreamA),
            Some(raised)
        );
        // Another stream's base fee does not follow this one.
        assert_eq!(
            chain.expected_base_fee(&[full.hash], StreamType::StreamB),
            Some(MIN_BASE_FEE_PER_GAS)
        );

        // A peer block declaring anything else is refused.
        let next = |base_fee: u128, txs: Vec<Transaction>| {
            Block::new(
                BlockHeader::new(vec![full.hash], 2, StreamType::StreamA, 4, base_fee),
                txs,
            )
        };
        assert_eq!(
            chain.validate_block_enhanced(&seal(&chain, next(MIN_BASE_FEE_PER_GAS, vec![]))),
            Err(BlockValidationError::UnexpectedBaseFee {
                declared: MIN_BASE_FEE_PER_GAS,
                expected: raised
            })
        );
        assert!(chain
            .validate_block_enhanced(&seal(&chain, next(raised, vec![])))
            .is_ok());

        // A fee one unit short of base fee times gas limit refuses the block; exactly
        // that amount is accepted.
        let required = raised * 21_000;
        let short = with_work(&chain, next(raised, vec![paying(2, 21_000, required - 1)]));
        match futures::executor::block_on(chain.add_block_unchecked(short)) {
            Err(BlockchainError::TransactionFailed { reason, .. }) => {
                assert!(reason.to_string().contains("does not cover base fee"))
            }
            other => panic!("expected the fee rule to refuse the block, got {:?}", other),
        }
        let exact = with_work(&chain, next(raised, vec![paying(2, 21_000, required)]));
        futures::executor::block_on(chain.add_block_unchecked(exact)).unwrap();
        assert_eq!(chain.get_nonce(sender), 3);
    }

    #[test]
    fn test_coinbase_and_base_fee_are_committed() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let mut header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        header.coinbase = Address([7u8; 20]);
        let block = seal(&blockchain, Block::new(header, vec![]));
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        // A relayer redirecting the payout, changing the base fee that sets the fee
        // split, or swapping in its own signing key, changes both the proof-of-work hash
        // and the signed header.
        let tampers: [fn(&mut BlockHeader); 3] = [
            |h| h.coinbase = Address([8u8; 20]),
            |h| h.base_fee_per_gas += 1,
            |h| h.miner_key_hash = crate::types::Hash([1u8; 32]),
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

    /// Stream C blocks have no proof of work. Peers reject them, and the local path
    /// does too, so a node never holds blocks its peers refuse.
    #[test]
    fn test_stream_c_block_is_refused_locally() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let block = Block::new(
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamC, 4, 1_000_000_000),
            vec![],
        );
        let err =
            futures::executor::block_on(blockchain.add_block_unchecked(block.clone())).unwrap_err();
        assert!(err.to_string().contains("Stream C"), "{}", err);
        assert!(!blockchain.has_block_hash(&block.hash));
    }

    #[test]
    fn test_header_signature_must_be_ml_dsa() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let header = BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = seal(&blockchain, Block::new(header, vec![]));
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        // The same block re-signed with a valid SLH-DSA or ML-DSA-65 key. The scheme
        // is checked before the committed key hash, so the scheme is what it is
        // refused for.
        let signing_hash = block.header.calculate_signing_hash();
        for other in [
            crate::pqc::PqAccount::new_sphincsplus().expect("SLH-DSA keygen"),
            crate::pqc::PqAccount::new_dilithium3(),
        ] {
            let sig = other
                .sign(crate::pqc::SignaturePurpose::BlockHeader, &signing_hash)
                .expect("signing");
            assert!(crate::pqc::PqAccount::verify_signature(
                crate::pqc::SignaturePurpose::BlockHeader,
                &signing_hash,
                &sig
            ));
            let mut resigned = block.clone();
            resigned.header.pq_signature = Some(sig);
            assert_eq!(
                blockchain.validate_block_enhanced(&resigned),
                Err(BlockValidationError::InvalidMinerSignature(
                    "header signatures must be ML-DSA-87".to_string()
                ))
            );
        }
    }

    /// A relayer cannot re-sign a block with its own ML-DSA key: the header commits to
    /// the hash of the miner's key, and changing that hash breaks the work.
    #[test]
    fn test_header_resigned_with_another_key_is_refused() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let header = BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = seal(&blockchain, Block::new(header, vec![]));
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        let relayer = crate::pqc::PqAccount::new_ml_dsa_87();
        let mut resigned = block.clone();
        resigned.header.pq_signature = Some(
            relayer
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );
        assert_eq!(
            blockchain.validate_block_enhanced(&resigned),
            Err(BlockValidationError::InvalidMinerSignature(
                "signature key does not match miner_key_hash".to_string()
            ))
        );
    }

    /// HDR-4: from Fork 6 on the miner signs the block hash, so the signature covers
    /// the transactions. Below it the signature leaves them out, so a body swapped
    /// under the same header still carries a valid signature (the proof of work is
    /// what refuses it). A block signed under the other block's rule is refused.
    #[test]
    fn test_header_signature_covers_the_block_from_fork6() {
        use crate::consensus::forks::ForkSchedule;
        let forks = ForkSchedule::for_chain(1, Some(1), Some(2), Some(3)).unwrap();
        let mut chain = Blockchain::new();
        chain.set_forks(forks);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let mut parent = genesis.hash;
        futures::executor::block_on(chain.add_block_unchecked(genesis)).unwrap();

        let account = crate::pqc::PqAccount::new_dilithium3();
        let other_body = vec![sqisign_transfer(&account, [2u8; 20], 1, 21_000, 0)];
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        // Mined by `miner`, signed for `purpose` over `message(block)`.
        let make = |chain: &Blockchain,
                    parent,
                    number,
                    purpose,
                    message: fn(&Block) -> crate::types::Hash| {
            let mut header =
                BlockHeader::new(vec![parent], number, StreamType::StreamA, 4, 1_000_000_000);
            header.hash_version = forks.rules_version(number);
            header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
            header.difficulty = chain
                .expected_difficulty(&header.parent_hashes, header.stream_type)
                .expect("parents known");
            if let Some(root) = chain.expected_state_root(&header.parent_hashes) {
                header.state_root = root;
            }
            let mut block = with_work(chain, Block::new(header, vec![]));
            loop {
                block.hash = block.calculate_hash();
                if crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
                    break;
                }
                block.header.nonce += 1;
            }
            block.header.pq_signature = Some(miner.sign(purpose, &message(&block)).unwrap());
            block
        };
        let v1 = crate::pqc::SignaturePurpose::BlockHeader;
        let v2 = crate::pqc::SignaturePurpose::BlockHashV2;
        let signing_hash: fn(&Block) -> crate::types::Hash = |b| b.header.calculate_signing_hash();
        let block_hash: fn(&Block) -> crate::types::Hash = |b| b.hash;
        let refused =
            || BlockValidationError::InvalidMinerSignature("signature does not verify".to_string());

        // (number, purpose, message, valid)
        let cases = [
            (1, v2, block_hash, false),
            (1, v1, signing_hash, true),
            (2, v1, signing_hash, false),
            (2, v2, signing_hash, false),
            (2, v2, block_hash, true),
            // Fork 7 keeps the rule.
            (3, v1, signing_hash, false),
            (3, v2, block_hash, true),
        ];
        for (number, purpose, message, valid) in cases {
            let block = make(&chain, parent, number, purpose, message);
            let checked = Blockchain::check_block(block.clone(), &forks);
            if !valid {
                assert_eq!(checked.err(), Some(refused()), "{number}");
                continue;
            }
            // A body swapped under the same header: the signature still verifies
            // below Fork 6, and no longer from it on.
            let mut swapped = block.clone();
            swapped.transactions = other_body.clone();
            swapped.hash = swapped.calculate_hash();
            assert_eq!(
                Blockchain::validate_pq_signature(&swapped).is_ok(),
                number < 2,
                "{number}"
            );

            let checked = checked.unwrap();
            assert!(futures::executor::block_on(chain.add_checked_block(checked)).unwrap());
            parent = block.hash;
        }
        assert_eq!(chain.latest_block_number(), 3);
    }

    #[test]
    fn test_genesis_block_passes_enhanced_validation() {
        let mut blockchain = Blockchain::new();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        futures::executor::block_on(blockchain.add_block_unchecked(genesis.clone())).unwrap();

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

    /// TX-6 (SPEC.md): a transaction with a zero fee is refused, except the genesis
    /// system transaction from the zero address.
    #[test]
    fn test_zero_fee_transaction_is_refused() {
        let secret = [1u8; 32];
        let free = signed_transaction(&secret, [2u8; 20], 100, 0, 0);
        let error =
            Blockchain::verify_tx_stateless(&free, crate::types::DEFAULT_CHAIN_ID, false, 1, true)
                .unwrap_err();
        assert!(
            error.to_string().contains("fee must be greater than zero"),
            "{error}"
        );
        let paying = signed_transaction(&secret, [2u8; 20], 100, MIN_FEE, 0);
        assert!(Blockchain::verify_tx_stateless(
            &paying,
            crate::types::DEFAULT_CHAIN_ID,
            false,
            1,
            true
        )
        .is_ok());
    }

    /// DAG-3 (SPEC.md): no rule refuses a repeated parent hash. A block that names
    /// the same parent twice is valid, and the repeat changes nothing: its number,
    /// difficulty and work are those of the block with the parent once.
    #[test]
    fn test_repeated_parent_counts_once() {
        let mut blockchain = Blockchain::new();
        let now = now_secs();
        let g = local_block(&mut blockchain, vec![], 0, StreamType::StreamA, now - 100);
        let a1 = local_block(&mut blockchain, vec![g], 1, StreamType::StreamA, now - 50);

        assert_eq!(
            blockchain.expected_block_number(&[a1, a1]),
            blockchain.expected_block_number(&[a1])
        );
        assert_eq!(
            blockchain.expected_difficulty(&[a1, a1], StreamType::StreamA),
            blockchain.expected_difficulty(&[a1], StreamType::StreamA)
        );
        assert_eq!(
            blockchain.expected_cumulative_work(&[a1, a1], StreamType::StreamA, 512),
            blockchain.expected_cumulative_work(&[a1], StreamType::StreamA, 512)
        );

        let mut header = BlockHeader::new(vec![a1, a1], 2, StreamType::StreamA, 1, 1_000_000_000);
        header.timestamp = now - 10;
        let block = seal(&blockchain, Block::new(header, vec![]));
        assert_eq!(blockchain.validate_block_enhanced(&block), Ok(()));
        let hash = block.hash;
        futures::executor::block_on(blockchain.add_block_for_sync(block)).unwrap();
        assert!(blockchain.get_block_by_hash(&hash).is_some());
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
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create a transaction
        let tx = signed_transaction(&sender_secret, receiver, 100, MIN_FEE, 0);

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
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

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
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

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
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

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

    /// The size limit is checked on the exact serialized size: a block of
    /// MAX_BLOCK_SIZE bytes passes and one byte more is refused.
    #[test]
    fn test_block_size_limit_uses_the_serialized_size() {
        let header = BlockHeader::new(
            vec![[1u8; 32].into()],
            1,
            StreamType::StreamA,
            4,
            1_000_000_000,
        );
        let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, 0);
        let base = bincode::serialize(&Block::new(header.clone(), vec![tx.clone()]))
            .unwrap()
            .len();
        tx.data = vec![0u8; MAX_BLOCK_SIZE - base];
        let at_limit = Block::new(header.clone(), vec![tx.clone()]);
        assert_eq!(bincode::serialize(&at_limit).unwrap().len(), MAX_BLOCK_SIZE);
        assert!(Blockchain::validate_block_limits(&at_limit).is_ok());

        tx.data.push(0);
        let over = Block::new(header, vec![tx]);
        match Blockchain::validate_block_limits(&over) {
            Err(BlockValidationError::BlockSizeExceeded { size, max }) => {
                assert_eq!((size, max), (MAX_BLOCK_SIZE + 1, MAX_BLOCK_SIZE));
            }
            other => panic!("expected BlockSizeExceeded, got {:?}", other),
        }
    }

    /// LIM-1: from Fork 7 on, public keys don't count toward the block size limit. A
    /// block at the limit passes and one byte more is refused, on the peer path and
    /// on the local one, and below Fork 7 the same block is over it.
    #[test]
    fn test_public_keys_do_not_count_toward_the_block_size_from_fork7() {
        use crate::consensus::forks::{RULES_VERSION_FORK6, RULES_VERSION_FORK7};
        use crate::pqc::{PqAccountType, PqSignature};
        let chain = Blockchain::new();
        let sized = |account_type: PqAccountType| {
            PqSignature::new(
                account_type,
                vec![1; account_type.signature_size()],
                vec![2; account_type.public_key_size()],
            )
        };
        let limits = |block: &Block| {
            let peer = Blockchain::validate_block_limits(block);
            assert_eq!(peer.is_ok(), chain.validate_block_structure(block).is_ok());
            peer
        };

        for account_type in [PqAccountType::Dilithium3, PqAccountType::MlDsa87] {
            let mut header = BlockHeader::new(
                vec![[1u8; 32].into()],
                1,
                StreamType::StreamA,
                4,
                1_000_000_000,
            );
            header.timestamp = 1_700_000_000;
            header.hash_version = RULES_VERSION_FORK7;
            header.pq_signature = Some(sized(PqAccountType::MlDsa87));
            let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, 0);
            tx.pq_signature = Some(sized(account_type));
            // As many as fit, then data up to the exact limit.
            let empty = Block::with_hash(header, vec![], Default::default());
            let room = MAX_BLOCK_SIZE - empty.limited_size();
            let count = room / tx.limited_size(RULES_VERSION_FORK7);
            let mut block = empty;
            block.transactions = vec![tx; count];
            let left = MAX_BLOCK_SIZE - block.limited_size();
            block.transactions[0].data = vec![0; left];

            let full = bincode::serialize(&block).unwrap().len();
            let keys = 2592 + count * account_type.public_key_size();
            assert_eq!(full - keys, MAX_BLOCK_SIZE);
            assert!(limits(&block).is_ok());
            // The most a block can take in full.
            assert!(full < 63 * 1024 * 1024 / 10, "{full}");

            let mut before = block.clone();
            before.header.hash_version = RULES_VERSION_FORK6;
            assert_eq!(
                limits(&before),
                Err(BlockValidationError::BlockSizeExceeded {
                    size: full,
                    max: MAX_BLOCK_SIZE
                })
            );

            let mut over = block.clone();
            over.transactions[0].data.push(0);
            assert_eq!(
                limits(&over),
                Err(BlockValidationError::BlockSizeExceeded {
                    size: MAX_BLOCK_SIZE + 1,
                    max: MAX_BLOCK_SIZE
                })
            );

            // A key whose length, or whose signature's length, is not its type's
            // counts, so that nothing large hides in it.
            for change in [
                |sig: &mut PqSignature| sig.public_key.push(0),
                |sig: &mut PqSignature| sig.signature.truncate(1),
            ] {
                let mut odd = Block::with_hash(
                    block.header.clone(),
                    block.transactions[1..2].to_vec(),
                    Default::default(),
                );
                change(odd.transactions[0].pq_signature.as_mut().unwrap());
                assert_eq!(odd.limited_size(), odd.encoded_size() - 2592);
            }
        }
    }

    #[test]
    fn test_block_with_tampered_hash_rejected() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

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

    /// H-1: a block is checked without its parents before it is stored as an orphan.
    /// A mined and signed block passes; each broken field is refused by its check.
    #[test]
    fn test_precheck_block_refuses_blocks_that_fail_parentless_checks() {
        let floor = crate::pow::initial_difficulty(StreamType::StreamA);
        let header = |parents: Vec<crate::types::Hash>, stream, difficulty| {
            BlockHeader::new(parents, 5, stream, difficulty, 1_000_000_000)
        };
        let parent: crate::types::Hash = [7u8; 32].into();
        let good = mine_and_sign(Block::new(
            header(vec![parent], StreamType::StreamA, floor),
            vec![],
        ));
        assert_eq!(
            Blockchain::precheck_block(&good, &Default::default()),
            Ok(())
        );

        let check =
            |block: &Block| Blockchain::precheck_block(block, &Default::default()).unwrap_err();

        let mut bad_hash = good.clone();
        bad_hash.hash.0[31] ^= 1;
        assert!(matches!(
            check(&bad_hash),
            BlockValidationError::InvalidBlockHash { .. }
        ));

        let mut unsigned = good.clone();
        unsigned.header.pq_signature = None;
        assert!(matches!(
            check(&unsigned),
            BlockValidationError::InvalidMinerSignature(_)
        ));

        // Declared far above the floor but not mined: the hash cannot meet it.
        let no_pow = Block::new(header(vec![parent], StreamType::StreamA, 1 << 40), vec![]);
        assert!(matches!(
            check(&no_pow),
            BlockValidationError::InsufficientProofOfWork { .. }
        ));

        let below_floor = mine_and_sign(Block::new(
            header(vec![parent], StreamType::StreamA, floor - 1),
            vec![],
        ));
        assert!(matches!(
            check(&below_floor),
            BlockValidationError::UnexpectedDifficulty { .. }
        ));

        let stream_c = Block::new(header(vec![parent], StreamType::StreamC, floor), vec![]);
        assert_eq!(check(&stream_c), BlockValidationError::UnsupportedStream);

        // Genesis's number, with a parent: it would pass without a signature.
        let mut number_zero = header(vec![parent], StreamType::StreamA, floor);
        number_zero.block_number = 0;
        assert!(matches!(
            check(&Block::new(number_zero, vec![])),
            BlockValidationError::InvalidBlockNumber { .. }
        ));

        // A properly mined and signed block with another hash version (I-3).
        let mut other_version = header(vec![parent], StreamType::StreamA, floor);
        other_version.hash_version = 2;
        let other_version = mine_and_sign(Block::new(other_version, vec![]));
        assert_eq!(
            check(&other_version),
            BlockValidationError::WrongRulesVersion {
                declared: 2,
                expected: 1
            }
        );

        let no_parents = Block::new(header(vec![], StreamType::StreamA, floor), vec![]);
        assert_eq!(check(&no_parents), BlockValidationError::NoParents);

        let many_parents = Block::new(
            header(
                (0..=crate::blockchain::MAX_PARENT_HASHES as u8)
                    .map(|i| [i; 32].into())
                    .collect(),
                StreamType::StreamA,
                floor,
            ),
            vec![],
        );
        assert!(matches!(
            check(&many_parents),
            BlockValidationError::TooManyParentHashes { .. }
        ));

        let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, 0);
        tx.data = vec![0u8; crate::blockchain::MAX_BLOCK_SIZE];
        let oversized = Block::new(header(vec![parent], StreamType::StreamA, floor), vec![tx]);
        assert!(matches!(
            check(&oversized),
            BlockValidationError::BlockSizeExceeded { .. }
        ));
    }

    /// A block's own number picks the rules version it must declare (VER-3), on the
    /// peer path and on the local one.
    #[test]
    fn test_rules_version_follows_the_block_number() {
        use crate::blockchain::block::HASH_VERSION_BLAKE3;
        use crate::consensus::forks::{
            ForkSchedule, RULES_VERSION_FORK5, RULES_VERSION_FORK6, RULES_VERSION_FORK7,
        };
        let forks = ForkSchedule::for_chain(1, Some(2), Some(4), Some(5)).unwrap();
        let mut chain = Blockchain::new();
        chain.set_forks(forks);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        futures::executor::block_on(chain.add_block_unchecked(genesis.clone())).unwrap();

        let mut parent = genesis.hash;
        for (number, right, wrong) in [
            (1, HASH_VERSION_BLAKE3, RULES_VERSION_FORK5),
            (2, RULES_VERSION_FORK5, HASH_VERSION_BLAKE3),
            (3, RULES_VERSION_FORK5, RULES_VERSION_FORK6),
            (4, RULES_VERSION_FORK6, RULES_VERSION_FORK7),
            (5, RULES_VERSION_FORK7, RULES_VERSION_FORK6),
        ] {
            let block = |version| {
                let mut header =
                    BlockHeader::new(vec![parent], number, StreamType::StreamA, 4, 1_000_000_000);
                header.hash_version = version;
                seal(&chain, Block::new(header, vec![]))
            };
            let refused = BlockValidationError::WrongRulesVersion {
                declared: wrong,
                expected: right,
            };
            let (good, bad) = (block(right), block(wrong));
            let message = refused.to_string();
            assert_eq!(
                Blockchain::check_block(bad.clone(), &forks).err(),
                Some(refused)
            );
            let error = futures::executor::block_on(chain.add_block_for_sync(bad)).unwrap_err();
            assert!(error.to_string().contains(&message), "{error}");

            let checked = Blockchain::check_block(good.clone(), &forks).unwrap();
            assert!(futures::executor::block_on(chain.add_checked_block(checked)).unwrap());
            parent = good.hash;
        }
        assert_eq!(chain.latest_block_number(), 5);
    }

    #[test]
    fn test_add_block_for_sync_rejects_invalid_block() {
        let mut blockchain = Blockchain::new();

        // Create genesis
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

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
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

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
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create and add a block
        let tx = signed_transaction(&sender_secret, [2u8; 20], 100, MIN_FEE, 0);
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
        // Create blockchain with default chain ID (DEFAULT_CHAIN_ID)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create transaction with correct chain ID (DEFAULT_CHAIN_ID)
        let tx = Transaction::new(sender, receiver, 100, MIN_FEE, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID) // Correct chain ID
            .sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(block_header, vec![tx]));

        // Should be accepted
        assert!(futures::executor::block_on(blockchain.add_block_unchecked(block)).is_ok());
        assert_eq!(blockchain.get_balance(receiver), 100);
    }

    #[test]
    fn test_transaction_with_wrong_chain_id_rejected() {
        // Create blockchain with default chain ID (DEFAULT_CHAIN_ID)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create transaction with wrong chain ID (1 = Ethereum mainnet)
        let tx = Transaction::new(sender, receiver, 100, MIN_FEE, 0)
            .with_chain_id(1) // Wrong chain ID
            .sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(block_header, vec![tx]));

        // Should be rejected due to chain ID mismatch
        let result = futures::executor::block_on(blockchain.add_block_unchecked(block));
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
        // Create blockchain with default chain ID (DEFAULT_CHAIN_ID)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create transaction with chain ID 0 (invalid)
        let tx = Transaction::new(sender, receiver, 100, MIN_FEE, 0)
            .with_chain_id(0) // Invalid chain ID
            .sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(block_header, vec![tx]));

        // Should be rejected due to chain ID mismatch (expected DEFAULT_CHAIN_ID, got 0)
        let result = futures::executor::block_on(blockchain.add_block_unchecked(block));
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
        // Create blockchain with default chain ID (DEFAULT_CHAIN_ID)
        let mut blockchain = classical_test_chain();

        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain.set_balance(sender, 1000 + MIN_FEE).unwrap();

        // Create transaction without chain ID (legacy pre-EIP-155): it would replay
        // across IronDAG networks, so it is rejected
        let tx = Transaction::new(sender, receiver, 100, MIN_FEE, 0).sign(&sender_secret);

        // Create block with transaction
        let block_header =
            BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(block_header, vec![tx]));

        let result = futures::executor::block_on(blockchain.add_block_unchecked(block));
        assert!(result.is_err());
        assert!(format!("{}", result.unwrap_err()).contains("chain ID"));
    }

    #[test]
    fn test_transaction_replay_different_chain() {
        // This test simulates a replay attack where a transaction signed for one chain
        // is submitted to a different chain

        // Create blockchain with default chain ID (DEFAULT_CHAIN_ID)
        let mut blockchain_default = classical_test_chain();
        let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let genesis = Block::new(genesis_header, vec![]);
        let genesis_hash_default = genesis.hash;
        futures::executor::block_on(blockchain_default.add_block_unchecked(genesis)).unwrap();

        // Set up sender with balance on the default chain
        let sender_secret = [1u8; 32];
        let sender = Transaction::derive_address_from_public_key(
            &SigningKey::from_bytes(&sender_secret)
                .verifying_key()
                .to_bytes(),
        );
        let receiver = [2u8; 20];
        blockchain_default
            .set_balance(sender, 1000 + MIN_FEE)
            .unwrap();

        // Create transaction signed for the default chain
        let tx = Transaction::new(sender, receiver, 100, MIN_FEE, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign(&sender_secret);

        // Transaction is accepted on the default chain
        let block_header = BlockHeader::new(
            vec![genesis_hash_default],
            1,
            StreamType::StreamA,
            4,
            1_000_000_000,
        );
        let block = with_work(
            &blockchain_default,
            Block::new(block_header, vec![tx.clone()]),
        );
        assert!(futures::executor::block_on(blockchain_default.add_block_unchecked(block)).is_ok());

        // Now try to replay the same transaction on a different chain (e.g., chain 1337)
        // Note: We can't easily create a blockchain with a different chain_id using Blockchain::new()
        // since it uses the default. The chain_id validation happens in validate_transaction
        // which checks tx.chain_id against self.chain_id.

        // For this test, we verify that the transaction has chain_id set
        assert_eq!(tx.chain_id, Some(crate::types::DEFAULT_CHAIN_ID));

        // The key protection is that if this tx were submitted to a chain with chain_id 1337,
        // it would be rejected because tx.chain_id (DEFAULT_CHAIN_ID) != blockchain.chain_id (1337)
    }

    // ============================================================================
    // Fork 1: cumulative work committed in the header
    // ============================================================================

    /// The header's cumulative work is covered by the proof-of-work hash, the signed
    /// header and the header hash, on both mined streams.
    #[test]
    fn test_cumulative_work_is_committed() {
        for stream in [StreamType::StreamA, StreamType::StreamB] {
            let parent = crate::types::Hash([1u8; 32]);
            let block = Block::new(
                BlockHeader::new(vec![parent], 1, stream, 4, 1_000_000_000),
                vec![],
            );
            // The lowest bit and one above 64 bits: all 16 bytes are hashed.
            for bit in [0, 100] {
                let mut changed = block.clone();
                changed.header.cumulative_work ^= 1u128 << bit;
                assert_ne!(changed.calculate_hash(), block.hash);
                assert_ne!(
                    changed.header.calculate_signing_hash(),
                    block.header.calculate_signing_hash()
                );
                assert_ne!(
                    changed.header.calculate_header_hash(),
                    block.header.calculate_header_hash()
                );
            }
        }
    }

    /// The field survives every way a block is kept or sent: the bincode form, the
    /// block store, gossip as a full and as a compact block, and a sync response.
    #[test]
    fn test_cumulative_work_round_trips() {
        use crate::network::sync::CompactBlock;
        use crate::network::NetworkMessage;
        use crate::storage::{BlockStore, Database};

        // Above 64 bits, so a narrowed field would not come back the same.
        let work = (7u128 << 100) + 12_345;
        let mut header = BlockHeader::new(
            vec![crate::types::Hash([1u8; 32])],
            1,
            StreamType::StreamB,
            4,
            1_000_000_000,
        );
        header.cumulative_work = work;
        let block = Block::new(header, vec![]);
        let same = |other: &Block| {
            other.header.cumulative_work == work
                && other.hash == block.hash
                && other.calculate_hash() == block.hash
        };

        let decoded: Block = bincode::deserialize(&bincode::serialize(&block).unwrap()).unwrap();
        assert!(same(&decoded));

        let dir = tempfile::tempdir().unwrap();
        let db = std::sync::Arc::new(Database::open(dir.path().join("db")).unwrap());
        let store = BlockStore::new(&db);
        store.put(&block).unwrap();
        assert!(same(&store.get(&block.hash).unwrap().unwrap()));

        let message = NetworkMessage::Blocks {
            blocks: vec![block.clone()],
        };
        let NetworkMessage::Blocks { blocks } =
            bincode::deserialize(&bincode::serialize(&message).unwrap()).unwrap()
        else {
            panic!("decoded another message");
        };
        assert!(blocks.len() == 1 && same(&blocks[0]));

        let message = NetworkMessage::NewCompactBlock {
            compact_block: CompactBlock::from_block(&block, &Default::default()),
        };
        let NetworkMessage::NewCompactBlock { compact_block } =
            bincode::deserialize(&bincode::serialize(&message).unwrap()).unwrap()
        else {
            panic!("decoded another message");
        };
        assert!(same(&compact_block.to_block(Default::default()).unwrap()));

        // A GetBlocksAfter response: the block count, then the blocks, as
        // network.rs writes it and network/sync.rs reads it.
        let mut payload = 1u64.to_le_bytes().to_vec();
        payload.extend_from_slice(&bincode::serialize(&vec![block.clone()]).unwrap());
        let blocks: Vec<Block> = bincode::deserialize(&payload[8..]).unwrap();
        assert!(blocks.len() == 1 && same(&blocks[0]));
    }

    /// A block must commit the work its past gives. The same block declaring another
    /// value, mined and signed again so that nothing else is wrong with it, is
    /// refused on the peer path and on the local path, and changes nothing: not the
    /// best tip, not the applied order, not the stored blocks.
    #[test]
    fn test_block_with_wrong_cumulative_work_is_refused() {
        use crate::consensus::order::{own_work, STREAM_B_WORK_WEIGHT};
        use crate::error::BlockchainError;
        use futures::executor::block_on;

        let mut chain = Blockchain::new();
        let now = now_secs();
        let g = local_block(&mut chain, vec![], 0, StreamType::StreamA, now - 100);
        let a1 = local_block(&mut chain, vec![g], 1, StreamType::StreamA, now - 50);
        let b1 = local_block(&mut chain, vec![g], 1, StreamType::StreamB, now - 49);
        // Genesis and a1 at Stream A's initial difficulty, b1 at Stream B's.
        let past_work = 2 * u128::from(crate::pow::INITIAL_DIFFICULTY_A)
            + u128::from(crate::pow::INITIAL_DIFFICULTY_B) * STREAM_B_WORK_WEIGHT;

        for stream in [StreamType::StreamA, StreamType::StreamB] {
            // A block of this stream that merges both tips.
            let right = seal(
                &chain,
                Block::new(
                    BlockHeader::new(vec![a1, b1], 2, stream, 0, 1_000_000_000),
                    vec![],
                ),
            );
            let expected = right.header.cumulative_work;
            assert_eq!(
                expected,
                past_work + own_work(stream, right.header.difficulty)
            );

            let state = |chain: &Blockchain| {
                (
                    chain.dag().best_tip(),
                    chain.dag().len(),
                    chain.sync_tip(),
                    chain.applied_blocks().to_vec(),
                    chain.get_blocks().len(),
                )
            };
            let before = state(&chain);
            // One more, one less, nothing, and more than any honest chain has.
            for declared in [expected + 1, expected - 1, 0, u128::MAX] {
                let mut wrong = right.clone();
                wrong.header.cumulative_work = declared;
                let wrong = mine_and_sign(wrong);
                assert_ne!(wrong.hash, right.hash);
                // Its proof of work, signature and other header rules all hold.
                assert_eq!(chain.validate_block_enhanced(&wrong), Ok(()));

                for local in [false, true] {
                    let result = if local {
                        block_on(chain.add_block_unchecked(wrong.clone()))
                    } else {
                        block_on(chain.add_block_for_sync(wrong.clone())).map(|_| ())
                    };
                    match result {
                        Err(BlockchainError::UnexpectedCumulativeWork {
                            declared: d,
                            expected: e,
                        }) => assert_eq!((d, e), (declared, expected)),
                        other => panic!(
                            "expected the work check to refuse the block, got {:?}",
                            other
                        ),
                    }
                    assert!(!chain.has_block_hash(&wrong.hash));
                    assert!(!chain.dag().contains(&wrong.hash));
                    assert_eq!(state(&chain), before);
                }
            }

            // The block with the right work is accepted, on the peer path for
            // Stream A and the local path for Stream B.
            if stream == StreamType::StreamA {
                assert!(block_on(chain.add_block_for_sync(right.clone())).unwrap());
            } else {
                block_on(chain.add_block_unchecked(right.clone())).unwrap();
            }
            assert_eq!(chain.dag().work(&right.hash), Some(expected));
            assert_eq!(chain.sync_tip(), Some((right.hash, expected)));
        }
    }

    /// Genesis commits its own work, which is all the work it has.
    #[test]
    fn test_genesis_with_wrong_cumulative_work_is_refused() {
        use crate::error::BlockchainError;
        let mut chain = Blockchain::new();
        let mut header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        assert_eq!(header.cumulative_work, 4);
        header.cumulative_work = 5;
        let err = futures::executor::block_on(
            chain.add_block_unchecked(Block::new(header.clone(), vec![])),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                BlockchainError::UnexpectedCumulativeWork {
                    declared: 5,
                    expected: 4
                }
            ),
            "{:?}",
            err
        );
        assert!(chain.get_blocks().is_empty());

        header.cumulative_work = 4;
        futures::executor::block_on(chain.add_block_unchecked(Block::new(header, vec![]))).unwrap();
        assert_eq!(chain.get_blocks().len(), 1);
    }

    /// A chain on which the miner found a block of each stream after genesis.
    async fn mined_by_both_streams(
        forks: crate::consensus::forks::ForkSchedule,
    ) -> std::sync::Arc<tokio::sync::RwLock<Blockchain>> {
        let mut chain = Blockchain::new();
        chain.set_forks(forks);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        chain.add_block_unchecked(genesis).await.unwrap();
        chain.set_ready();
        let chain = std::sync::Arc::new(tokio::sync::RwLock::new(chain));
        let mut manager = crate::mining::MiningManager::new(chain.clone(), Address([9u8; 20]));
        manager.set_dilithium_keypair(crate::pqc::PqAccount::new_ml_dsa_87());
        manager.start_mining().await;

        // Wait for a mined block of each stream, at most two minutes.
        let mut waited_ms = 0;
        loop {
            let blocks = chain.read().await.get_blocks();
            let mined = |stream| {
                blocks
                    .iter()
                    .any(|b| !b.header.parent_hashes.is_empty() && b.header.stream_type == stream)
            };
            if mined(StreamType::StreamA) && mined(StreamType::StreamB) {
                break;
            }
            assert!(waited_ms < 120_000, "no mined block of each stream");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            waited_ms += 50;
        }
        manager.stop_mining().await;
        chain
    }

    /// A block the miner builds from its template commits the work the node derives
    /// for it once it is in the DAG. Both streams mine here and merge each other's
    /// blocks.
    #[tokio::test]
    async fn test_mined_blocks_commit_the_work_the_node_computes() {
        let chain = mined_by_both_streams(Default::default()).await;
        let chain = chain.read().await;
        for block in chain.get_blocks() {
            assert_eq!(
                chain.dag().work(&block.hash),
                Some(block.header.cumulative_work),
                "block {} of stream {:?}",
                block.header.block_number,
                block.header.stream_type
            );
        }
    }

    /// From the height of Fork 5 on, the miners of both streams put its version in
    /// their blocks; with the old one their own node would refuse every block.
    #[tokio::test]
    async fn test_both_miners_follow_fork5() {
        use crate::consensus::forks::{ForkSchedule, RULES_VERSION_FORK5};
        let chain =
            mined_by_both_streams(ForkSchedule::for_chain(1, Some(1), None, None).unwrap()).await;
        for block in &chain.read().await.get_blocks()[1..] {
            assert_eq!(block.header.hash_version, RULES_VERSION_FORK5);
        }
    }

    /// D3a: a block's state changes are all-or-nothing, each committed block has an
    /// undo record, EVM reverts are failed receipts, and the local and sync paths
    /// execute identically.
    mod atomic_blocks {
        use super::*;
        use crate::error::BlockchainError;
        use crate::evm::EvmTransactionExecutor;
        use crate::storage::{BlockStore, Database};
        use crate::types::Hash;
        use futures::executor::block_on;
        use std::sync::Arc;

        const BASE_FEE: u128 = 1_000_000_000;
        /// Base fee for the 200,000 gas a contract transaction declares, plus a tip, so
        /// every transaction pays the coinbase and burns.
        const FEE: u128 = BASE_FEE * 200_000 + 100_000;
        const ALICE: [u8; 32] = [1u8; 32];
        const BOB: [u8; 32] = [2u8; 32];
        const CAROL: [u8; 32] = [3u8; 32];
        const COINBASE: Address = Address([7u8; 20]);
        const RECEIVER: Address = Address([9u8; 20]);
        const SLOT_0: [u8; 32] = [0u8; 32];

        fn address_of(secret: &[u8; 32]) -> Address {
            Transaction::derive_address_from_public_key(
                &SigningKey::from_bytes(secret).verifying_key().to_bytes(),
            )
        }

        thread_local! {
            /// The blocks the helpers below have built in the running test. These
            /// tests build blocks before any chain holds their parents, and a block
            /// commits the work of its past (Fork 1), so the helpers keep the past.
            static BUILT: std::cell::RefCell<crate::consensus::order::CanonicalDag> =
                Default::default();
        }

        /// Commit the block's work from the blocks built so far and remember the
        /// block. A block on a parent that is not among them (a sealed block) is left
        /// as it is: `seal` commits its work from the chain.
        fn built(mut block: Block) -> Block {
            BUILT.with(|dag| {
                let mut dag = dag.borrow_mut();
                let (_, node) = crate::consensus::order::DagNode::of(&block);
                if node.parents.iter().all(|p| dag.contains(p)) {
                    block.header.cumulative_work = dag.work_for(&node);
                    block.hash = block.calculate_hash();
                    dag.insert(block.hash, node);
                }
            });
            block
        }

        fn genesis_block() -> Block {
            built(Block::new(
                BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE),
                vec![],
            ))
        }

        /// A chain with the EVM on and `genesis` added, on disk when `dir` is given.
        /// It accepts Ed25519 signatures, which these tests sign with.
        fn test_chain(dir: Option<&std::path::Path>, genesis: &Block) -> Blockchain {
            let mut chain = match dir {
                Some(dir) => {
                    let db = Arc::new(Database::open(dir.join("db")).unwrap());
                    let mut chain = Blockchain::with_storage(db.clone()).unwrap();
                    chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
                    chain
                }
                None => {
                    let mut chain = Blockchain::new();
                    chain.evm_executor = Some(EvmTransactionExecutor::new());
                    chain
                }
            };
            chain.evm_enabled = true;
            chain.set_allow_classical_signatures(true);
            block_on(chain.add_block_unchecked(genesis.clone())).unwrap();
            chain
        }

        /// A block's header names its parents, and the DAG in memory holds every link.
        /// Accepting a block writes no record of them beside the block.
        #[test]
        fn a_blocks_links_are_stored_only_in_the_block() {
            use crate::storage::key_prefix::{BLOCK, CHILDREN, PARENTS};
            use crate::storage::STORAGE_VERSION;

            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let a = block_on_parents(vec![genesis.hash], 1, vec![]);
            let b = block_on_parents(vec![a.hash], 2, vec![]);
            for block in [&a, &b] {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
            }

            let database = chain.database().unwrap();
            let stored = |tag| database.scan_prefix_collect(&[STORAGE_VERSION, tag]).len();
            assert_eq!(stored(BLOCK), 3);
            assert_eq!((stored(CHILDREN), stored(PARENTS)), (0, 0));
        }

        fn block_on_top(parent: Hash, number: u64, txs: Vec<Transaction>) -> Block {
            block_on_parents(vec![parent], number, txs)
        }

        fn block_on_parents(parents: Vec<Hash>, number: u64, txs: Vec<Transaction>) -> Block {
            let mut header = BlockHeader::new(parents, number, StreamType::StreamA, 4, BASE_FEE);
            header.coinbase = COINBASE;
            built(Block::new(header, txs))
        }

        fn transfer(secret: &[u8; 32], to: Address, value: u128, nonce: u64) -> Transaction {
            signed_transaction(secret, to, value, FEE, nonce)
        }

        /// A contract deployment (`to` is the zero address) or a contract call.
        fn evm_transaction(
            secret: &[u8; 32],
            to: Address,
            value: u128,
            nonce: u64,
            data: Vec<u8>,
        ) -> Transaction {
            Transaction::with_data(address_of(secret), to, value, FEE, nonce, data, 200_000)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(secret)
        }

        /// Creation code that deploys `runtime` (at most 32 bytes): PUSHn runtime,
        /// MSTORE at 0, RETURN the last n bytes of the word.
        fn creation_code(runtime: &[u8]) -> Vec<u8> {
            let n = runtime.len() as u8;
            let mut code = vec![0x5f + n];
            code.extend_from_slice(runtime);
            code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, n, 0x60, 32 - n, 0xf3]);
            code
        }

        /// Runtime code: add one to storage slot 0.
        /// PUSH1 0, SLOAD, PUSH1 1, ADD, PUSH1 0, SSTORE, STOP
        const COUNTER: [u8; 10] = [0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00];
        /// Runtime code: write 42 to storage slot 0, then revert.
        /// PUSH1 42, PUSH1 0, SSTORE, PUSH1 0, PUSH1 0, REVERT
        const STORE_THEN_REVERT: [u8; 10] =
            [0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x00, 0x60, 0x00, 0xfd];

        fn slot_0(chain: &Blockchain, contract: Address) -> Option<Vec<u8>> {
            chain
                .evm_executor()
                .unwrap()
                .get_contract_storage(contract, &SLOT_0)
        }

        fn word(value: u8) -> Vec<u8> {
            let mut word = vec![0u8; 32];
            word[31] = value;
            word
        }

        /// Everything a block can change for the given accounts, on disk and in the
        /// caches.
        #[derive(Debug, PartialEq)]
        struct StateSnapshot {
            accounts: Vec<(u128, u64)>,
            cached: Vec<Option<(u128, u64)>>,
            burned: u128,
            last_applied: Option<(u64, Hash)>,
        }

        fn snapshot(chain: &Blockchain, addresses: &[Address]) -> StateSnapshot {
            // Read the cache first: get_balance refreshes it from the database.
            let cached = addresses
                .iter()
                .map(|a| chain.accounts.get(a).map(|s| (s.balance, s.nonce)))
                .collect();
            StateSnapshot {
                cached,
                accounts: addresses
                    .iter()
                    .map(|a| (chain.get_balance(*a), chain.get_nonce(*a)))
                    .collect(),
                burned: chain.get_total_fees_burned(),
                last_applied: chain.last_applied_block().unwrap(),
            }
        }

        /// What a 21,000-gas transfer paying `FEE` is charged (roadmap 1.7): 21,000
        /// gas at `FEE` over its gas limit, rounded down.
        const TRANSFER_CHARGE: u128 = FEE / 21_000 * 21_000;

        /// What applied transactions were charged, from their receipts, and the
        /// coinbase share and burned part of those charges.
        fn paid(chain: &Blockchain, txs: &[&Transaction]) -> (u128, u128, u128) {
            let (mut charged, mut share, mut burned) = (0, 0, 0);
            for tx in txs {
                let receipt = chain.get_tx_receipt(&tx.hash).unwrap();
                let charge = receipt.effective_gas_price * u128::from(receipt.gas_used);
                let (s, b) =
                    crate::mining::split_transaction_fee(charge, BASE_FEE, receipt.gas_used);
                charged += charge;
                share += s;
                burned += b;
            }
            (charged, share, burned)
        }

        fn reward_and_split() -> (u128, u128, u128) {
            let (share, burned) =
                crate::mining::split_transaction_fee(TRANSFER_CHARGE, BASE_FEE, 21_000);
            let reward = crate::mining::get_block_reward(1, StreamType::StreamA);
            (reward, share, burned)
        }

        /// Transaction 3 of 4 is time-locked past this block, which makes the block
        /// invalid (a transaction that only fails against the state is skipped
        /// instead). The block is rejected and nothing it did is left behind. A
        /// second block with only the valid transactions is accepted.
        fn failed_block_leaves_no_trace(storage: bool, sync: bool) {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(storage.then(|| dir.path()), &genesis);
            let (alice, bob) = (address_of(&ALICE), address_of(&BOB));
            chain.set_balance(alice, 10 * FEE).unwrap();
            chain.set_balance(bob, FEE + 50).unwrap();

            let good = vec![
                transfer(&ALICE, RECEIVER, 100, 0),
                transfer(&ALICE, RECEIVER, 200, 1),
                transfer(&ALICE, RECEIVER, 300, 2),
            ];
            let bad = Transaction::new(bob, RECEIVER, 10, FEE, 0)
                .with_execute_at_block(100)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(&BOB);
            let watched = [alice, bob, RECEIVER, COINBASE];
            let before = snapshot(&chain, &watched);

            let add = |chain: &mut Blockchain, txs: Vec<Transaction>| {
                let block = block_on_top(genesis.hash, 1, txs);
                if sync {
                    let block = seal(chain, block);
                    let result = block_on(chain.add_block_for_sync(block.clone())).map(|_| ());
                    (block, result)
                } else {
                    let result = block_on(chain.add_block_unchecked(block.clone()));
                    (block, result)
                }
            };

            let (block, result) = add(
                &mut chain,
                vec![
                    good[0].clone(),
                    good[1].clone(),
                    bad.clone(),
                    good[2].clone(),
                ],
            );
            match result {
                Err(BlockchainError::TransactionFailed { index, tx_hash, .. }) => {
                    assert_eq!(index, 2);
                    assert_eq!(tx_hash, bad.hash);
                }
                other => panic!("expected TransactionFailed, got {:?}", other),
            }

            assert_eq!(snapshot(&chain, &watched), before);
            assert_eq!(chain.latest_block_number(), 0);
            assert!(!chain.has_block_hash(&block.hash));
            if let Some(db) = chain.database() {
                for tx in &block.transactions {
                    assert!(chain.get_tx_receipt(&tx.hash).is_none());
                }
                assert!(chain.get_block_undo(&block.hash).is_none());
                assert!(BlockStore::new(&db).get(&block.hash).unwrap().is_none());
            }

            // The transactions before the bad one were not consumed.
            let (block, result) = add(&mut chain, good.clone());
            result.unwrap();
            let (reward, share, burned) = reward_and_split();
            assert_eq!(
                chain.get_balance(alice),
                10 * FEE - 600 - 3 * TRANSFER_CHARGE
            );
            assert_eq!(chain.get_nonce(alice), 3);
            assert_eq!(chain.get_balance(RECEIVER), 600);
            assert_eq!(chain.get_balance(bob), FEE + 50);
            assert_eq!(chain.get_nonce(bob), 0);
            assert_eq!(chain.get_balance(COINBASE), reward + 3 * share);
            assert_eq!(chain.get_total_fees_burned(), 3 * burned);
            if chain.database().is_some() {
                for tx in &good {
                    assert!(chain.get_tx_receipt(&tx.hash).unwrap().success);
                }
                assert!(chain.get_block_undo(&block.hash).is_some());
            }
        }

        #[test]
        fn test_failed_block_leaves_no_trace_local() {
            failed_block_leaves_no_trace(true, false);
        }

        #[test]
        fn test_failed_block_leaves_no_trace_sync() {
            failed_block_leaves_no_trace(true, true);
        }

        #[test]
        fn test_failed_block_leaves_no_trace_in_memory() {
            failed_block_leaves_no_trace(false, false);
        }

        /// D3b-1: a transaction that does not apply to the state (it cannot pay, or
        /// its nonce is not the sender's next) is skipped. The block is kept, and the
        /// skipped transaction changes nothing, pays no fee and gets no receipt.
        fn failing_transaction_is_skipped(storage: bool, sync: bool) {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(storage.then(|| dir.path()), &genesis);
            let (alice, bob) = (address_of(&ALICE), address_of(&BOB));
            chain.set_balance(alice, 10 * FEE).unwrap();
            // Enough for the value or the fee, not for both.
            chain.set_balance(bob, FEE + 50).unwrap();

            let applied = vec![
                transfer(&ALICE, RECEIVER, 100, 0),
                transfer(&ALICE, RECEIVER, 200, 1),
            ];
            let cannot_pay = transfer(&BOB, RECEIVER, 100, 0);
            let wrong_nonce = transfer(&ALICE, RECEIVER, 300, 5);
            let block = block_on_top(
                genesis.hash,
                1,
                vec![
                    applied[0].clone(),
                    cannot_pay.clone(),
                    wrong_nonce.clone(),
                    applied[1].clone(),
                ],
            );
            let block = if sync {
                let block = seal(&chain, block);
                assert!(block_on(chain.add_block_for_sync(block.clone())).unwrap());
                block
            } else {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
                block
            };

            let (reward, share, burned) = reward_and_split();
            assert!(chain.has_block_hash(&block.hash));
            assert_eq!(
                chain.get_balance(alice),
                10 * FEE - 300 - 2 * TRANSFER_CHARGE
            );
            assert_eq!(chain.get_nonce(alice), 2);
            assert_eq!(chain.get_balance(bob), FEE + 50);
            assert_eq!(chain.get_nonce(bob), 0);
            assert_eq!(chain.get_balance(RECEIVER), 300);
            assert_eq!(chain.get_balance(COINBASE), reward + 2 * share);
            assert_eq!(chain.get_total_fees_burned(), 2 * burned);
            for tx in &applied {
                assert!(chain.get_transaction_by_hash(&tx.hash).is_some());
            }
            for tx in [&cannot_pay, &wrong_nonce] {
                assert!(chain.get_transaction_by_hash(&tx.hash).is_none());
            }
            if chain.database().is_some() {
                for tx in &applied {
                    assert!(chain.get_tx_receipt(&tx.hash).unwrap().success);
                }
                for tx in [&cannot_pay, &wrong_nonce] {
                    assert!(chain.get_tx_receipt(&tx.hash).is_none());
                }
                let undo = chain.get_block_undo(&block.hash).unwrap();
                assert_eq!(undo.tx_hashes, vec![applied[0].hash, applied[1].hash]);
            }
        }

        #[test]
        fn test_failing_transaction_is_skipped_local() {
            failing_transaction_is_skipped(true, false);
        }

        #[test]
        fn test_failing_transaction_is_skipped_sync() {
            failing_transaction_is_skipped(true, true);
        }

        #[test]
        fn test_failing_transaction_is_skipped_in_memory() {
            failing_transaction_is_skipped(false, false);
        }

        /// D3b: two sibling blocks that carry the same transaction, as two miners
        /// sharing a pool produce, are both kept in either arrival order. Before
        /// D3b-1 the second to arrive was rejected whole, so two nodes could keep
        /// opposite siblings and refuse each other's later blocks. State follows the
        /// best tip (D3b-3): the losing sibling waits until a block merges both,
        /// the shared transaction then applies once, and both arrival orders end in
        /// the same applied order and balances.
        #[test]
        fn test_sibling_blocks_with_the_same_transaction_are_both_kept() {
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let shared = transfer(&ALICE, RECEIVER, 100, 0);
            let next = transfer(&ALICE, RECEIVER, 200, 1);
            let mut sealer = test_chain(None, &genesis);
            sealer.set_balance(alice, 10 * FEE).unwrap();
            let x = seal(&sealer, block_on_top(genesis.hash, 1, vec![shared.clone()]));
            let y = seal(
                &sealer,
                block_on_top(genesis.hash, 1, vec![shared.clone(), next.clone()]),
            );
            for block in [&x, &y] {
                assert!(block_on(sealer.add_block_for_sync(block.clone())).unwrap());
            }
            let z = seal(&sealer, block_on_parents(vec![x.hash, y.hash], 2, vec![]));
            let (reward, share, burned) = reward_and_split();
            let reward_2 = crate::mining::get_block_reward(2, StreamType::StreamA);

            let mut dirs = Vec::new();
            let mut chains = Vec::new();
            for order in [[&x, &y], [&y, &x]] {
                let dir = tempfile::tempdir().unwrap();
                let mut chain = test_chain(Some(dir.path()), &genesis);
                chain.set_balance(alice, 10 * FEE).unwrap();
                for block in order {
                    assert!(block_on(chain.add_block_for_sync(block.clone())).unwrap());
                }
                // Both are stored; only the best tip is applied.
                assert!(chain.has_block_hash(&x.hash) && chain.has_block_hash(&y.hash));
                assert!(chain.is_block_applied(&x.hash) != chain.is_block_applied(&y.hash));

                // A block that merges both applies the other one too.
                assert!(block_on(chain.add_block_for_sync(z.clone())).unwrap());
                assert!(chain.is_block_applied(&x.hash) && chain.is_block_applied(&y.hash));
                assert_eq!(chain.get_nonce(alice), 2);
                assert_eq!(
                    chain.get_balance(alice),
                    10 * FEE - 300 - 2 * TRANSFER_CHARGE
                );
                assert_eq!(chain.get_balance(RECEIVER), 300);
                assert_eq!(
                    chain.get_balance(COINBASE),
                    2 * reward + reward_2 + 2 * share
                );
                assert_eq!(chain.get_total_fees_burned(), 2 * burned);
                assert!(chain.get_tx_receipt(&shared.hash).unwrap().success);
                assert!(chain.get_tx_receipt(&next.hash).unwrap().success);
                dirs.push(dir);
                chains.push(chain);
            }
            assert_eq!(chains[0].applied_blocks(), chains[1].applied_blocks());

            // [genesis, s1, s2, z]: s2 skipped its copy of the shared transaction, so
            // undoing it leaves the receipt s1 wrote. Undo goes newest first only.
            let chain = &mut chains[0];
            let (s1, s2) = (chain.applied_blocks()[1], chain.applied_blocks()[2]);
            assert_eq!(chain.last_applied_block().unwrap(), Some((3, z.hash)));
            assert!(!chain
                .get_block_undo(&s2)
                .unwrap()
                .tx_hashes
                .contains(&shared.hash));
            assert!(block_on(chain.undo_block(&s1)).is_err());
            block_on(chain.undo_block(&z.hash)).unwrap();
            block_on(chain.undo_block(&s2)).unwrap();
            assert_eq!(chain.last_applied_block().unwrap(), Some((1, s1)));
            assert!(chain.get_tx_receipt(&shared.hash).unwrap().success);
            block_on(chain.undo_block(&s1)).unwrap();
            assert_eq!(chain.get_nonce(alice), 0);
            assert!(chain.get_tx_receipt(&shared.hash).is_none());
            assert_eq!(chain.last_applied_block().unwrap(), Some((0, genesis.hash)));
        }

        /// An address's history lists each transaction once, newest first, though
        /// parallel blocks carry the same one, and only once it applies.
        #[test]
        fn test_address_history_lists_a_shared_transaction_once() {
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let shared = transfer(&ALICE, RECEIVER, 100, 0);
            let next = transfer(&ALICE, RECEIVER, 200, 1);
            let x = block_with_work(vec![genesis.hash], 1, 10, vec![shared.clone()]);
            let y = block_with_work(vec![genesis.hash], 1, 5, vec![shared.clone(), next.clone()]);
            let z = block_with_work(vec![x.hash, y.hash], 2, 10, vec![]);

            for arrival in [[&x, &y], [&y, &x]] {
                let mut chain = test_chain(None, &genesis);
                chain.set_balance(alice, 10 * FEE).unwrap();
                for block in arrival {
                    block_on(chain.add_block_unchecked(block.clone())).unwrap();
                }
                let history = |chain: &Blockchain, address, limit| {
                    let found = chain.address_transactions(&address, limit);
                    found.iter().map(|tx| tx.hash).collect::<Vec<_>>()
                };
                // Only x applies until a block merges y.
                assert_eq!(history(&chain, alice, 50), [shared.hash]);
                block_on(chain.add_block_unchecked(z.clone())).unwrap();
                assert_eq!(history(&chain, alice, 50), [next.hash, shared.hash]);
                assert_eq!(history(&chain, RECEIVER, 50), [next.hash, shared.hash]);
                assert_eq!(history(&chain, RECEIVER, 1), [next.hash]);
                assert!(history(&chain, Address([0x77; 20]), 50).is_empty());

                // Undoing blocks takes their transactions out again.
                block_on(chain.undo_block(&z.hash)).unwrap();
                block_on(chain.undo_block(&y.hash)).unwrap();
                assert_eq!(history(&chain, alice, 50), [shared.hash]);
                assert_eq!(history(&chain, RECEIVER, 50), [shared.hash]);
                block_on(chain.undo_block(&x.hash)).unwrap();
                assert!(history(&chain, alice, 50).is_empty());
                assert!(chain.blocks_read().txs_by_address.is_empty());
            }
        }

        /// TPS counts a transaction once, though parallel blocks carry the same one,
        /// and only while it is applied.
        #[test]
        fn test_tps_counts_a_shared_transaction_once() {
            let genesis = genesis_block();
            let shared = transfer(&ALICE, RECEIVER, 100, 0);
            let next = transfer(&ALICE, RECEIVER, 200, 1);
            let x = block_with_work(vec![genesis.hash], 1, 10, vec![shared.clone()]);
            let y = block_with_work(vec![genesis.hash], 1, 5, vec![shared, next]);
            let z = block_with_work(vec![x.hash, y.hash], 2, 10, vec![]);

            let mut chain = test_chain(None, &genesis);
            chain.set_balance(address_of(&ALICE), 10 * FEE).unwrap();
            for block in [&x, &y] {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
            }
            // Only x applies until a block merges y, which skips its copy.
            assert_eq!(chain.get_tps(100), 0.01);
            block_on(chain.add_block_unchecked(z.clone())).unwrap();
            assert_eq!(chain.get_tps(100), 0.02);
            block_on(chain.undo_block(&z.hash)).unwrap();
            block_on(chain.undo_block(&y.hash)).unwrap();
            assert_eq!(chain.get_tps(100), 0.01);
            assert_eq!(chain.get_tps(0), 0.0);
        }

        /// Blocks that share a number give the same answer by number in any arrival
        /// order: the first of them in the applied order, else the lowest hash.
        #[test]
        fn test_a_shared_number_gives_the_same_block_in_any_arrival_order() {
            let genesis = genesis_block();
            let a1 = block_with_work(vec![genesis.hash], 1, 10, vec![]);
            let b1 = block_with_work(vec![genesis.hash], 1, 5, vec![]);
            let c1 = block_with_work(vec![genesis.hash], 1, 4, vec![]);
            // Two lighter side blocks: number 2 has no applied block.
            let b2 = block_with_work(vec![b1.hash], 2, 1, vec![]);
            let c2 = block_with_work(vec![c1.hash], 2, 1, vec![]);
            let merge = block_with_work(vec![a1.hash, b1.hash], 2, 10, vec![]);

            let mut answers = Vec::new();
            for arrival in [[&a1, &b1, &c1, &b2, &c2], [&c1, &b1, &a1, &c2, &b2]] {
                let mut chain = test_chain(None, &genesis);
                for block in arrival {
                    block_on(chain.add_block_unchecked((*block).clone())).unwrap();
                }
                let at =
                    |chain: &Blockchain, number| chain.get_block_by_number(number).unwrap().hash;
                assert_eq!(chain.applied_blocks(), &[genesis.hash, a1.hash]);
                assert_eq!(at(&chain, 1), a1.hash);
                assert_eq!(at(&chain, 2), b2.hash.min(c2.hash));

                // The merge applies b1 too, and is applied at number 2.
                block_on(chain.add_block_unchecked(merge.clone())).unwrap();
                let applied = chain.applied_blocks();
                let first = [a1.hash, b1.hash]
                    .into_iter()
                    .min_by_key(|h| applied.iter().position(|a| a == h))
                    .unwrap();
                assert_eq!(at(&chain, 1), first);
                assert_eq!(at(&chain, 2), merge.hash);
                answers.push((at(&chain, 1), at(&chain, 2)));
            }
            assert_eq!(answers[0], answers[1]);
        }

        /// A block on `parents` with the given difficulty, for the local path, which
        /// takes the declared difficulty as given (peer blocks must match D1).
        fn block_with_work(
            parents: Vec<Hash>,
            number: u64,
            difficulty: u64,
            txs: Vec<Transaction>,
        ) -> Block {
            let mut header =
                BlockHeader::new(parents, number, StreamType::StreamA, difficulty, BASE_FEE);
            header.coinbase = COINBASE;
            built(Block::new(header, txs))
        }

        /// D3b-3: state follows the best tip. A heavier branch arriving later undoes
        /// the blocks after the fork and applies its own; a transaction undone that
        /// way and not applied again is handed back for the pool. A block merging
        /// the losing branch then applies it on top. Two arrival orders of the same
        /// blocks end in the same state.
        #[test]
        fn test_state_follows_the_best_tip_across_a_branch_switch() {
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            const OTHER: Address = Address([8u8; 20]);
            let to_receiver = transfer(&ALICE, RECEIVER, 100, 0);
            let to_other = transfer(&ALICE, OTHER, 200, 0);
            let a1 = block_with_work(vec![genesis.hash], 1, 10, vec![to_receiver.clone()]);
            let b1 = block_with_work(vec![genesis.hash], 1, 5, vec![to_other.clone()]);
            let b2 = block_with_work(vec![b1.hash], 2, 20, vec![]);
            let merge = block_with_work(vec![b2.hash, a1.hash], 3, 10, vec![]);

            let mut results = Vec::new();
            let mut dirs = Vec::new();
            for arrival in [[&a1, &b1, &b2, &merge], [&b1, &b2, &a1, &merge]] {
                let dir = tempfile::tempdir().unwrap();
                let mut chain = test_chain(Some(dir.path()), &genesis);
                chain.set_balance(alice, 10 * FEE).unwrap();
                for block in arrival {
                    block_on(chain.add_block_unchecked((*block).clone())).unwrap();
                    if block.hash == b2.hash && arrival[0].hash == a1.hash {
                        // a1 was applied, then b2 made the b-branch best.
                        assert_eq!(chain.applied_blocks(), &[genesis.hash, b1.hash, b2.hash]);
                        assert_eq!(chain.get_balance(RECEIVER), 0);
                        assert_eq!(chain.get_balance(OTHER), 200);
                        assert!(chain.get_tx_receipt(&to_receiver.hash).is_none());
                        assert_eq!(
                            chain
                                .take_reorged_transactions()
                                .iter()
                                .map(|tx| tx.hash)
                                .collect::<Vec<_>>(),
                            vec![to_receiver.hash]
                        );
                    }
                    if block.hash == a1.hash && arrival[0].hash == b1.hash {
                        // A lighter side block: stored, not applied. The latest
                        // block is still the tip the state is applied to (D3b-4).
                        assert!(chain.has_block_hash(&a1.hash));
                        assert!(!chain.is_block_applied(&a1.hash));
                        assert_eq!(chain.get_latest_block().unwrap().hash, b2.hash);
                    }
                }
                // The merge applies a1, whose transfer reuses nonce 0: skipped.
                assert_eq!(
                    chain.applied_blocks(),
                    &[genesis.hash, b1.hash, b2.hash, a1.hash, merge.hash]
                );
                assert!(chain.get_block_undo(&a1.hash).unwrap().tx_hashes.is_empty());
                results.push((
                    [alice, RECEIVER, OTHER, COINBASE].map(|a| chain.get_balance(a)),
                    chain.get_nonce(alice),
                    chain.get_total_fees_burned(),
                    // What BLOCKHASH answers in the newest block: read from the DAG,
                    // so the order blocks arrived in leaves no trace in it.
                    chain.latest_evm_block_env().unwrap().block_hashes.to_vec(),
                ));
                dirs.push(dir);
            }
            assert_eq!(results[0], results[1]);
            assert_eq!(results[0].0[1], 0);
            assert_eq!(results[0].0[2], 200);
            assert_eq!(results[0].1, 1);
            assert!(!results[0].3.is_empty());
        }

        /// D3b-3 through the peer path, with consensus difficulty: a branch with more
        /// work arriving later replaces the applied one.
        #[test]
        fn test_peer_branch_with_more_work_switches_state() {
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let tx = transfer(&ALICE, RECEIVER, 100, 0);
            let mut sealer = test_chain(None, &genesis);
            sealer.set_balance(alice, 10 * FEE).unwrap();
            let a1 = seal(&sealer, block_on_top(genesis.hash, 1, vec![tx.clone()]));
            let b1 = seal(&sealer, block_on_top(genesis.hash, 1, vec![]));
            assert!(block_on(sealer.add_block_for_sync(b1.clone())).unwrap());
            let b2 = seal(&sealer, block_on_top(b1.hash, 2, vec![]));

            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_balance(alice, 10 * FEE).unwrap();
            assert!(block_on(chain.add_block_for_sync(a1.clone())).unwrap());
            assert!(block_on(chain.add_block_for_sync(b1.clone())).unwrap());
            assert!(block_on(chain.add_block_for_sync(b2.clone())).unwrap());
            assert_eq!(chain.applied_blocks(), &[genesis.hash, b1.hash, b2.hash]);
            assert!(chain.has_block_hash(&a1.hash) && !chain.is_block_applied(&a1.hash));
            assert_eq!(chain.get_balance(RECEIVER), 0);
            assert_eq!(chain.get_nonce(alice), 0);
            assert!(chain.get_tx_receipt(&tx.hash).is_none());
        }

        /// A database written before D3b-3 holds blocks but no applied-block log.
        /// Re-executing it on top of its state would pay every block reward again,
        /// so the node refuses to start on it.
        #[test]
        fn test_database_without_applied_log_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let db = Arc::new(Database::open(dir.path().join("db")).unwrap());
            BlockStore::new(&db).put(&genesis_block()).unwrap();
            let err = match Blockchain::with_storage(db) {
                Ok(_) => panic!("a database without an applied-block log was accepted"),
                Err(e) => e,
            };
            assert!(err.to_string().contains("fresh database"), "{}", err);
        }

        /// D3b-3: a block whose acceptance would undo more than `MAX_REORG_UNDO`
        /// blocks is refused and leaves nothing behind.
        #[test]
        fn test_switch_deeper_than_the_limit_is_refused() {
            let genesis = genesis_block();
            let mut chain = test_chain(None, &genesis);
            let mut parent = genesis.hash;
            for number in 1..=(crate::blockchain::MAX_REORG_UNDO as u64 + 1) {
                let block = block_with_work(vec![parent], number, 1, vec![]);
                parent = block.hash;
                block_on(chain.add_block_unchecked(block)).unwrap();
            }
            let applied = chain.applied_blocks().to_vec();
            let coinbase = chain.get_balance(COINBASE);

            let heavy = block_with_work(vec![genesis.hash], 1, 1_000_000, vec![]);
            let err = block_on(chain.add_block_unchecked(heavy.clone())).unwrap_err();
            // Its own error kind, so the network layer does not penalise the sender.
            assert!(matches!(err, BlockchainError::ReorgRefused(_)), "{:?}", err);
            assert!(err.to_string().contains("would undo more than"), "{}", err);
            assert!(!chain.has_block_hash(&heavy.hash));
            assert_eq!(chain.applied_blocks(), &applied[..]);
            assert_eq!(chain.get_balance(COINBASE), coinbase);

            // A block extending the current tip is still accepted.
            let next = block_with_work(vec![parent], applied.len() as u64, 1, vec![]);
            block_on(chain.add_block_unchecked(next.clone())).unwrap();
            assert!(chain.is_block_applied(&next.hash));
        }

        /// A peer block whose parents are all more than `STALE_BRANCH_DEPTH` numbers
        /// below the applied tip can never be applied here, so it is refused and not
        /// stored. A block on genesis at the lowest difficulty used to be stored for
        /// good. One just inside the bound is still stored.
        #[test]
        fn test_peer_block_far_below_the_applied_tip_is_refused() {
            let depth = crate::blockchain::STALE_BRANCH_DEPTH;
            let genesis = genesis_block();
            let sealer = test_chain(None, &genesis);
            let mut chain = test_chain(None, &genesis);
            let mut parent = genesis.hash;
            for number in 1..=depth {
                let block = block_with_work(vec![parent], number, 10, vec![]);
                parent = block.hash;
                block_on(chain.add_block_unchecked(block)).unwrap();
            }

            let inside = seal(&sealer, block_on_top(genesis.hash, 1, vec![]));
            assert!(block_on(chain.add_block_for_sync(inside.clone())).unwrap());
            assert!(chain.has_block_hash(&inside.hash));

            let tip = block_with_work(vec![parent], depth + 1, 10, vec![]);
            block_on(chain.add_block_unchecked(tip)).unwrap();
            let applied = chain.applied_blocks().to_vec();

            let stale = seal(&sealer, block_on_top(genesis.hash, 1, vec![]));
            let err = block_on(chain.add_block_for_sync(stale.clone())).unwrap_err();
            // The kind the network layer does not penalise: a peer that fell far
            // behind sends these honestly.
            assert!(matches!(err, BlockchainError::ReorgRefused(_)), "{:?}", err);
            assert!(!chain.has_block_hash(&stale.hash));
            assert_eq!(chain.applied_blocks(), &applied[..]);
        }

        /// L-3: the finalized block is `MAX_REORG_UNDO` blocks below the newest in
        /// the applied order, so a branch switch, which undoes at most that many, never
        /// undoes it. It used to be the 101st block by fork-choice rank, which a
        /// switch of 150 blocks could undo.
        #[test]
        fn test_finalized_block_survives_a_150_block_switch() {
            let depth = crate::blockchain::MAX_REORG_UNDO as u64;
            let genesis = genesis_block();
            let mut chain = test_chain(None, &genesis);
            assert_eq!(chain.get_finalized_block_hash().unwrap(), None);

            // genesis, a1 .. a350
            let mut a = vec![genesis.hash];
            for number in 1..=(depth + 150) {
                let block = block_with_work(vec![*a.last().unwrap()], number, 1, vec![]);
                a.push(block.hash);
                block_on(chain.add_block_unchecked(block)).unwrap();
            }
            let finalized = chain.get_finalized_block_hash().unwrap();
            assert_eq!(finalized, Some(a[150]));
            assert_eq!(chain.get_finalized_block_number().unwrap(), Some(150));

            // A heavier branch forking off at a200, 150 blocks below the tip: once it
            // outweighs a201 .. a350, the switch undoes all 150 of them.
            let mut b = vec![a[200]];
            for number in 201..=(depth + 150) {
                let block = block_with_work(vec![*b.last().unwrap()], number, 2, vec![]);
                b.push(block.hash);
                block_on(chain.add_block_unchecked(block)).unwrap();
                assert!(chain.is_block_applied(&a[150]));
            }
            assert!(!chain.is_block_applied(&a[201]));
            assert!(chain.is_block_applied(b.last().unwrap()));
            assert_eq!(chain.applied_blocks()[150], a[150]);
            assert_eq!(chain.get_finalized_block_hash().unwrap(), finalized);
        }

        /// Reopen the database a chain in `dir` just closed, retrying briefly in
        /// case another clone of the handle is still being dropped.
        fn reopen(dir: &std::path::Path) -> Arc<Database> {
            for _ in 0..100 {
                if let Ok(db) = Database::open(dir.join("db")) {
                    return Arc::new(db);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Arc::new(Database::open(dir.join("db")).unwrap())
        }

        /// Blocks in the crash test, each on the last.
        const CRASH_BLOCKS: u64 = 300;
        /// Set for the child process of the crash test: its data directory.
        const CRASH_DIR_ENV: &str = "IRONDAG_CRASH_TEST_DIR";

        /// The crash test's chain: block n moves 1 from Alice to the receiver.
        /// Headers carry the time, so the parent builds the blocks once and hands
        /// them to each child in this file of the data directory.
        const CRASH_BLOCKS_FILE: &str = "crash-blocks.bin";

        fn crash_blocks(genesis: &Block) -> Vec<Block> {
            let mut parent = genesis.hash;
            (1..=CRASH_BLOCKS)
                .map(|n| {
                    let block = block_on_top(parent, n, vec![transfer(&ALICE, RECEIVER, 1, n - 1)]);
                    parent = block.hash;
                    block
                })
                .collect()
        }

        /// The crash test's chain in `dir`, reopened from its database.
        fn reopen_crash_chain(dir: &std::path::Path, blocks: &[Block]) -> Blockchain {
            let db = reopen(dir);
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            chain.evm_enabled = true;
            chain.set_allow_classical_signatures(true);
            chain.exempt_from_state_root_checks(blocks.iter().map(|b| b.hash));
            chain
        }

        /// The child process of `a_killed_node_reopens_with_state_matching_its_log`:
        /// applies the crash test's blocks to the chain in `CRASH_DIR_ENV` until killed.
        /// Without that variable (the nightly run of all ignored tests) it does nothing.
        #[test]
        #[ignore = "run only as the child of the crash test"]
        fn crash_test_child() {
            let Some(dir) = std::env::var_os(CRASH_DIR_ENV).map(std::path::PathBuf::from) else {
                return;
            };
            let (genesis, blocks): (Block, Vec<Block>) =
                bincode::deserialize(&std::fs::read(dir.join(CRASH_BLOCKS_FILE)).unwrap()).unwrap();
            let mut chain = if dir.join("db").exists() {
                let mut chain = reopen_crash_chain(&dir, &blocks);
                block_on(chain.resume()).unwrap();
                chain
            } else {
                let mut chain = test_chain(Some(&dir), &genesis);
                chain
                    .set_balance(address_of(&ALICE), CRASH_BLOCKS as u128 * (FEE + 1))
                    .unwrap();
                chain.database().unwrap().flush().unwrap();
                chain
            };
            let done = chain.applied_blocks().len() - 1;
            println!("crash-test-child ready at {}", done);
            for block in &blocks[done..] {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
            }
        }

        /// A node killed while applying blocks reopens with its state matching its
        /// applied-block log: the applied blocks are a prefix of the chain, and the
        /// balance and nonce they move are exactly that prefix's. Each round kills a
        /// child process at a different moment and continues from what it left.
        #[test]
        fn a_killed_node_reopens_with_state_matching_its_log() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let blocks = crash_blocks(&genesis);
            std::fs::write(
                dir.path().join(CRASH_BLOCKS_FILE),
                bincode::serialize(&(&genesis, &blocks)).unwrap(),
            )
            .unwrap();
            let child_test = concat!(module_path!(), "::crash_test_child")
                .split_once("::")
                .unwrap()
                .1;
            let mut applied_before = 0;
            for round in 0..6u64 {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([child_test, "--exact", "--ignored", "--nocapture"])
                    .args(["--test-threads", "1"])
                    .env(CRASH_DIR_ENV, dir.path())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut lines =
                    std::io::BufRead::lines(std::io::BufReader::new(child.stdout.take().unwrap()));
                let ready = lines
                    .by_ref()
                    .map_while(Result::ok)
                    // libtest prints the test's name on the same line first.
                    .any(|line| line.contains("crash-test-child ready"));
                assert!(ready, "round {round}: the child never got ready");
                // Spread the kills over the run, from before the first durable flush
                // (200 ms) to several flushes in, landing mid-block most of the time.
                std::thread::sleep(std::time::Duration::from_millis(150 + round * 230));
                let _ = child.kill();
                let status = child.wait().unwrap();

                let chain = reopen_crash_chain(dir.path(), &blocks);
                let applied = chain.applied_blocks();
                let k = applied.len() - 1;
                println!("round {round}: {k} blocks applied, child {status}");
                assert_eq!(applied[0], genesis.hash);
                let expected: Vec<Hash> = blocks[..k].iter().map(|b| b.hash).collect();
                assert_eq!(&applied[1..], &expected[..], "round {round}: not a prefix");
                assert_eq!(chain.get_balance(RECEIVER), k as u128, "round {round}");
                assert_eq!(
                    chain.get_nonce(address_of(&ALICE)),
                    k as u64,
                    "round {round}"
                );
                assert!(
                    k >= applied_before,
                    "round {round}: lost blocks a clean reopen kept"
                );
                applied_before = k;
                drop(chain);
                if status.success() {
                    // The child finished before the kill: nothing left to crash.
                    assert_eq!(k as u64, CRASH_BLOCKS);
                    break;
                }
            }
        }

        /// Sync `client` from `server` the way `full_sync_impl` does, without the
        /// network: a locator fixed for the session, pages of `page` blocks.
        fn sync_from(server: &Blockchain, client: &mut Blockchain, page: usize) {
            let locator = client.sync_locator();
            let mut offset = 0;
            loop {
                let blocks = server.blocks_after(&locator, offset, page, usize::MAX);
                if blocks.is_empty() {
                    return;
                }
                offset += blocks.len();
                for block in blocks {
                    match block_on(client.add_block_unchecked(block)) {
                        Ok(()) => {}
                        Err(e) if e.to_string().contains("already exists") => {}
                        Err(e) => panic!("sync refused a block: {}", e),
                    }
                }
            }
        }

        /// D3b-5: the locator runs back along the selected chain, dense near the tip
        /// and doubling after, and always ends at the oldest block.
        #[test]
        fn test_sync_locator_runs_back_along_the_selected_chain() {
            let genesis = genesis_block();
            let mut chain = test_chain(None, &genesis);
            let mut hashes = vec![genesis.hash];
            for number in 1..=40 {
                let block = block_with_work(vec![*hashes.last().unwrap()], number, 1, vec![]);
                hashes.push(block.hash);
                block_on(chain.add_block_unchecked(block)).unwrap();
            }
            let locator = chain.sync_locator();
            let newest_first: Vec<Hash> = hashes.iter().rev().copied().collect();
            assert_eq!(&locator[..10], &newest_first[..10]);
            assert_eq!(locator.last(), Some(&genesis.hash));
            assert!(locator.len() < 20, "{} hashes", locator.len());
            // Each hash is further back than the one before it.
            let position = |h: &Hash| newest_first.iter().position(|x| x == h).unwrap();
            assert!(locator
                .windows(2)
                .all(|w| position(&w[0]) < position(&w[1])));
            // Genesis has difficulty 4, then forty blocks of difficulty 1.
            assert_eq!(chain.sync_tip(), Some((*hashes.last().unwrap(), 44)));
        }

        /// D3b-5: a node holding only genesis catches up, in pages.
        #[test]
        fn test_sync_catches_up_a_new_node() {
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let mut server = test_chain(None, &genesis);
            server.set_balance(alice, 10 * FEE).unwrap();
            let mut parent = genesis.hash;
            for number in 1..=7 {
                let txs = if number == 3 {
                    vec![transfer(&ALICE, RECEIVER, 100, 0)]
                } else {
                    vec![]
                };
                let block = block_with_work(vec![parent], number, 1, txs);
                parent = block.hash;
                block_on(server.add_block_unchecked(block)).unwrap();
            }
            let mut client = test_chain(None, &genesis);
            client.set_balance(alice, 10 * FEE).unwrap();

            sync_from(&server, &mut client, 3);
            assert_eq!(client.applied_blocks(), server.applied_blocks());
            assert_eq!(client.get_balance(RECEIVER), 100);
            assert_eq!(client.get_balance(COINBASE), server.get_balance(COINBASE));
        }

        /// D3b-5: the case number-based sync missed. The node holds its own block at
        /// height 1; the peer's heavier branch has blocks at heights 1 and 2 and has
        /// merged the node's block. Sync fetches the branch, the node switches to it,
        /// and both end with the same applied order.
        #[test]
        fn test_sync_fetches_a_heavier_branch_at_known_heights() {
            let genesis = genesis_block();
            let a1 = block_with_work(vec![genesis.hash], 1, 10, vec![]);
            let b1 = block_with_work(vec![genesis.hash], 1, 5, vec![]);
            let b2 = block_with_work(vec![b1.hash], 2, 20, vec![]);
            let merge = block_with_work(vec![b2.hash, a1.hash], 3, 10, vec![]);

            let mut server = test_chain(None, &genesis);
            for block in [&b1, &b2, &a1, &merge] {
                block_on(server.add_block_unchecked(block.clone())).unwrap();
            }
            let mut client = test_chain(None, &genesis);
            block_on(client.add_block_unchecked(a1.clone())).unwrap();
            assert_eq!(client.applied_blocks(), &[genesis.hash, a1.hash]);
            // The peer's tip is unknown here and claims more work.
            let (peer_tip, peer_work) = server.sync_tip().unwrap();
            assert!(!client.has_block_hash(&peer_tip));
            assert!(peer_work > client.sync_tip().unwrap().1);

            sync_from(&server, &mut client, 3);
            assert_eq!(client.applied_blocks(), server.applied_blocks());
            assert_eq!(
                client.applied_blocks(),
                &[genesis.hash, b1.hash, b2.hash, a1.hash, merge.hash]
            );
            // Nothing more to fetch.
            assert!(server
                .blocks_after(&client.sync_locator(), 0, 100, usize::MAX)
                .is_empty());
        }

        /// D3b-4: a node that stopped after storing a block and before applying it
        /// applies it in `resume`.
        #[test]
        fn test_resume_applies_stored_blocks() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let a1 = block_with_work(vec![genesis.hash], 1, 10, vec![]);
            let tx = transfer(&ALICE, RECEIVER, 100, 0);
            let a2 = block_with_work(vec![a1.hash], 2, 10, vec![tx.clone()]);
            {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                chain.set_balance(alice, 10 * FEE).unwrap();
                block_on(chain.add_block_unchecked(a1.clone())).unwrap();
                // The crash: a2 is stored, its state never applied.
                BlockStore::new(&chain.database().unwrap())
                    .put(&a2)
                    .unwrap();
            }

            let db = reopen(dir.path());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            chain.set_allow_classical_signatures(true);
            chain.exempt_from_state_root_checks([a1.hash, a2.hash]);
            assert_eq!(chain.applied_blocks(), &[genesis.hash, a1.hash]);

            block_on(chain.resume()).unwrap();
            assert_eq!(chain.applied_blocks(), &[genesis.hash, a1.hash, a2.hash]);
            assert_eq!(chain.get_balance(RECEIVER), 100);
            assert_eq!(chain.get_latest_block().unwrap().hash, a2.hash);
        }

        /// D3b-3: after a restart the node holds the same applied order and index,
        /// and can still switch branches with the stored undo records.
        #[test]
        fn test_restart_keeps_the_applied_order() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let tx = transfer(&ALICE, RECEIVER, 100, 0);
            let a1 = block_with_work(vec![genesis.hash], 1, 10, vec![tx.clone()]);
            let side = block_with_work(vec![genesis.hash], 1, 5, vec![]);
            let (applied, balance, burned, accounts) = {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                chain.set_balance(alice, 10 * FEE).unwrap();
                block_on(chain.add_block_unchecked(a1.clone())).unwrap();
                block_on(chain.add_block_unchecked(side.clone())).unwrap();
                (
                    chain.applied_blocks().to_vec(),
                    chain.get_balance(RECEIVER),
                    chain.get_total_fees_burned(),
                    chain.get_all_accounts(),
                )
            };
            assert!(burned > 0);
            assert!(accounts.contains_key(&alice) && accounts.contains_key(&RECEIVER));
            assert_eq!(applied, vec![genesis.hash, a1.hash]);

            let db = reopen(dir.path());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.set_allow_classical_signatures(true);
            chain.exempt_from_state_root_checks([a1.hash, side.hash]);
            assert_eq!(chain.applied_blocks(), &applied[..]);
            // The chain builds its DAG from its own read of the blocks; it matches
            // the DAG GhostDAG builds when it reads the store itself.
            let read = crate::consensus::GhostDAG::with_database(db);
            chain.with_dag(|dag| {
                assert_eq!(dag.len(), 3);
                assert_eq!(dag.len(), read.dag().len());
                assert_eq!(dag.ranked_tips(4), read.dag().ranked_tips(4));
                for hash in [genesis.hash, a1.hash, side.hash] {
                    assert_eq!(dag.work(&hash), read.dag().work(&hash));
                }
            });
            // Nothing is cached yet: the accounts come from the database.
            assert_eq!(chain.get_all_accounts(), accounts);
            assert_eq!(chain.get_total_fees_burned(), burned);
            assert_eq!(chain.get_balance(RECEIVER), balance);
            assert!(chain.get_transaction_by_hash(&tx.hash).is_some());
            assert!(chain.has_block_hash(&side.hash) && !chain.is_block_applied(&side.hash));

            // A heavier block on the side block: a1 is undone from its stored record.
            let heavy = block_with_work(vec![side.hash], 2, 100, vec![]);
            block_on(chain.add_block_unchecked(heavy.clone())).unwrap();
            assert_eq!(
                chain.applied_blocks(),
                &[genesis.hash, side.hash, heavy.hash]
            );
            assert_eq!(chain.get_balance(RECEIVER), 0);
            assert_eq!(chain.get_total_fees_burned(), 0);
            assert!(chain.get_transaction_by_hash(&tx.hash).is_none());
        }

        /// A node updated after a fork began holds blocks made under the old rules.
        /// At startup they go, with a block built on them, and so does what they did
        /// to state; the rest of the chain stays. A crash before the delete is
        /// repaired by the next start.
        #[test]
        fn test_blocks_made_under_old_rules_are_removed_at_startup() {
            use crate::consensus::forks::{ForkSchedule, RULES_VERSION_FORK5};
            let under_fork5 = |parent, number, difficulty| {
                let mut block = block_with_work(vec![parent], number, difficulty, vec![]);
                block.header.hash_version = RULES_VERSION_FORK5;
                block.hash = block.calculate_hash();
                built(block)
            };
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let early = transfer(&ALICE, RECEIVER, 100, 0);
            let late = transfer(&ALICE, RECEIVER, 50, 1);
            let b1 = block_with_work(vec![genesis.hash], 1, 10, vec![early]);
            // Number 2 is the fork: these are the outdated node's own blocks, and one
            // that follows the new rules but stands on them.
            let old2 = block_with_work(vec![b1.hash], 2, 10, vec![late.clone()]);
            let old3 = block_with_work(vec![old2.hash], 3, 10, vec![]);
            let on_old = under_fork5(old3.hash, 4, 10);
            // The network's lighter block.
            let new2 = under_fork5(b1.hash, 2, 5);
            let all = [&b1, &old2, &old3, &on_old, &new2];
            let burned = {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                chain.set_balance(address_of(&ALICE), 10 * FEE).unwrap();
                block_on(chain.add_block_unchecked(b1.clone())).unwrap();
                let burned = chain.get_total_fees_burned();
                for block in &all[1..] {
                    block_on(chain.add_block_unchecked((*block).clone())).unwrap();
                }
                assert_eq!(chain.get_balance(RECEIVER), 150);
                assert_eq!(chain.get_latest_block().unwrap().hash, on_old.hash);
                burned
            };

            let open = || {
                let db = reopen(dir.path());
                let mut chain = Blockchain::with_storage(db.clone()).unwrap();
                chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
                chain.set_allow_classical_signatures(true);
                chain.exempt_from_state_root_checks(all.map(|b| b.hash));
                chain.set_forks(ForkSchedule::for_chain(1, Some(2), None, None).unwrap());
                chain
            };
            let check_clean = || {
                let mut chain = open();
                assert_eq!(block_on(chain.discard_wrong_rules_blocks()).unwrap(), 0);
                block_on(chain.resume()).unwrap();
                assert_eq!(chain.get_block_count(), 3);
                assert_eq!(chain.applied_blocks(), &[genesis.hash, b1.hash, new2.hash]);
                assert_eq!(chain.get_balance(RECEIVER), 100);
                assert_eq!(chain.get_total_fees_burned(), burned);
                assert!(chain.get_transaction_by_hash(&late.hash).is_none());
                chain
            };
            assert_eq!(block_on(open().discard_wrong_rules_blocks()).unwrap(), 3);
            let chain = check_clean();

            // A crash after state moved back and before the delete: the blocks are
            // all still there.
            let db = chain.database().unwrap();
            for block in [&old2, &old3, &on_old] {
                BlockStore::new(&db).put(block).unwrap();
            }
            drop((chain, db));
            assert_eq!(block_on(open().discard_wrong_rules_blocks()).unwrap(), 3);

            // The chain goes on under the new rules.
            let mut chain = check_clean();
            let new3 = under_fork5(new2.hash, 3, 5);
            block_on(chain.add_block_unchecked(new3.clone())).unwrap();
            assert_eq!(chain.get_latest_block().unwrap().hash, new3.hash);
        }

        /// A node updated long after a fork goes back further than a branch switch may
        /// (`MAX_REORG_UNDO`).
        #[test]
        fn test_old_rules_blocks_past_the_reorg_limit_are_removed_at_startup() {
            use crate::blockchain::MAX_REORG_UNDO;
            use crate::consensus::forks::ForkSchedule;
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut blocks = vec![genesis.clone()];
            {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                for number in 1..=MAX_REORG_UNDO as u64 + 2 {
                    let parent = blocks.last().unwrap().hash;
                    let block = block_with_work(vec![parent], number, 10, vec![]);
                    block_on(chain.add_block_unchecked(block.clone())).unwrap();
                    blocks.push(block);
                }
            }
            let db = reopen(dir.path());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            chain.exempt_from_state_root_checks(blocks.iter().map(|b| b.hash));
            chain.set_forks(ForkSchedule::for_chain(1, Some(2), None, None).unwrap());
            assert_eq!(
                block_on(chain.discard_wrong_rules_blocks()).unwrap(),
                MAX_REORG_UNDO + 1
            );
            assert_eq!(chain.applied_blocks(), &[genesis.hash, blocks[1].hash]);
        }

        /// A node started with another `--chain-id` refuses the data directory and
        /// removes nothing from it, though that chain's blocks follow rules the other
        /// chain ID has no fork for.
        #[test]
        fn test_the_blocks_of_another_chain_are_not_removed_at_startup() {
            use crate::consensus::forks::ForkSchedule;
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(424_242, Some(1), None, None).unwrap();
            let block1 = ruled_block(forks, vec![genesis.hash], 1, Hash::zero(), COINBASE, vec![]);
            {
                let mut chain = forked_chain(Some(dir.path()), &genesis, forks);
                block_on(chain.add_block_unchecked(block1.clone())).unwrap();
                let db = chain.database().unwrap();
                assert!(db.check_chain_id(424_242).unwrap());
            }
            drop(reopen(dir.path()));

            let started = tokio::runtime::Runtime::new().unwrap().block_on(async {
                let node = crate::node::Node::new(crate::node::NodeConfig {
                    data_dir: dir.path().join("db").to_str().unwrap().to_string(),
                    chain_id: 424_243,
                    enable_mining: false,
                    ..Default::default()
                })
                .await;
                node.start().await
            });
            let err = started.expect_err("refuses the data of another chain");
            assert!(err.contains("holds chain 424242"), "{}", err);
            let db = reopen(dir.path());
            let kept = BlockStore::new(&db).get(&block1.hash).unwrap();
            assert!(kept.is_some(), "the other chain's block is gone");
        }

        /// A genesis block `add_block` takes, and a chain on a new database in `dir`.
        fn genesis_and_empty_chain(dir: &std::path::Path) -> (Block, Blockchain) {
            let mut header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, BASE_FEE);
            header.timestamp = now_secs() - 100;
            let db = Arc::new(Database::open(dir.join("db")).unwrap());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            (Block::new(header, vec![]), chain)
        }

        fn allocation(byte: u8, balance: u128) -> crate::types::GenesisAllocation {
            crate::types::GenesisAllocation {
                address: hex::encode([byte; 20]),
                balance,
                public_key: String::new(),
                signature: String::new(),
            }
        }

        /// Every key and value the chain's database holds.
        fn stored(chain: &Blockchain) -> Vec<(Vec<u8>, Vec<u8>)> {
            chain.database().unwrap().scan_prefix_bytes(&[]).collect()
        }

        /// Genesis allocations are all checked before anything is written: one that
        /// fails leaves no balance and no block, so the next start creates genesis
        /// again. They used to go in after the block, one write each, and a failure
        /// left a stored genesis that later starts never gave its balances.
        #[test]
        fn a_failed_genesis_leaves_nothing_stored() {
            let (dir, clean_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (genesis, mut chain) = genesis_and_empty_chain(dir.path());
            let (_, clean) = genesis_and_empty_chain(clean_dir.path());
            let bad = crate::types::GenesisAllocation {
                address: "not an address".to_string(),
                ..allocation(1, 5)
            };
            assert!(block_on(chain.add_genesis(genesis, &[allocation(1, 5), bad])).is_err());
            assert!(!chain.has_blocks_in_storage().unwrap());
            assert_eq!(stored(&chain), stored(&clean));
        }

        /// Writing the allocations before the genesis block stores exactly what adding
        /// the block first did: genesis pays nothing and holds no transactions.
        #[test]
        fn genesis_allocations_first_store_the_same_state() {
            let (dir, old_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (genesis, mut chain) = genesis_and_empty_chain(dir.path());
            let (_, mut old) = genesis_and_empty_chain(old_dir.path());
            let allocations = [allocation(1, 5), allocation(2, 7)];

            block_on(chain.add_genesis(genesis.clone(), &allocations)).unwrap();
            block_on(old.add_block(genesis)).unwrap();
            old.apply_genesis_allocations(&allocations).unwrap();

            assert_eq!(stored(&chain), stored(&old));
            drop(chain);
            let chain = Blockchain::with_storage(reopen(dir.path())).unwrap();
            assert!(chain.has_blocks_in_storage().unwrap());
            assert_eq!(chain.get_balance(Address([1; 20])), 5);
            assert_eq!(chain.get_balance(Address([2; 20])), 7);
        }

        /// The transaction count and the stored-blocks check read cheap sources and
        /// still give the right answers, before and after a restart. A transaction
        /// counts once, when applied: the side block's copy of it does not count.
        #[test]
        fn test_counts_and_storage_check_across_a_restart() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let alice = address_of(&ALICE);
            let tx = transfer(&ALICE, RECEIVER, 100, 0);
            let a1 = block_with_work(vec![genesis.hash], 1, 10, vec![tx.clone()]);
            let side = block_with_work(vec![genesis.hash], 1, 5, vec![tx.clone()]);
            {
                let empty = Arc::new(Database::open(dir.path().join("empty")).unwrap());
                assert!(!Blockchain::with_storage(empty)
                    .unwrap()
                    .has_blocks_in_storage()
                    .unwrap());
            }
            {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                chain.set_balance(alice, 10 * FEE).unwrap();
                block_on(chain.add_block_unchecked(a1.clone())).unwrap();
                block_on(chain.add_block_unchecked(side.clone())).unwrap();
                assert!(chain.has_blocks_in_storage().unwrap());
                assert_eq!(chain.transaction_count(), 1);
                let db = chain.database().unwrap();
                let store = BlockStore::new(&db);
                for block in [&genesis, &a1, &side] {
                    assert!(store.get(&block.hash).unwrap().is_some());
                }
            }

            let chain = Blockchain::with_storage(reopen(dir.path())).unwrap();
            assert!(chain.has_blocks_in_storage().unwrap());
            assert_eq!(chain.get_block_count(), 3);
            assert_eq!(chain.transaction_count(), 1);
        }

        /// GhostDAG writes blocks only to its own database. When that is not the
        /// chain's database, the chain still writes each block itself.
        #[test]
        fn test_block_is_stored_when_ghostdag_uses_another_database() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let other = Arc::new(Database::open(dir.path().join("other")).unwrap());
            let mut ghostdag = crate::consensus::GhostDAG::with_database(other);
            ghostdag.add_block(&genesis).unwrap();
            chain.set_ghostdag(Arc::new(tokio::sync::RwLock::new(ghostdag)));

            let a1 = block_on_top(genesis.hash, 1, vec![]);
            block_on(chain.add_block_unchecked(a1.clone())).unwrap();
            let db = chain.database().unwrap();
            let store = BlockStore::new(&db);
            assert!(store.get(&a1.hash).unwrap().is_some());
        }

        /// A call that reverts does not reject the block: the sender pays the fee, the
        /// nonce advances, the receipt says failed, and none of the call's state is kept.
        #[test]
        fn test_evm_revert_is_a_failed_receipt() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();

            let deploy = evm_transaction(
                &ALICE,
                Address::zero(),
                0,
                0,
                creation_code(&STORE_THEN_REVERT),
            );
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let receipt = chain.get_tx_receipt(&deploy.hash).unwrap();
            assert!(receipt.success);
            let contract = Address(receipt.contract_address.unwrap());
            assert_eq!(
                chain.evm_executor().unwrap().get_contract_code(contract),
                Some(STORE_THEN_REVERT.to_vec())
            );
            let balance_before = chain.get_balance(alice);

            // The call sends 5 along and reverts after writing to storage.
            let call = evm_transaction(&ALICE, contract, 5, 1, vec![0u8; 4]);
            let block2 = block_on_top(block1.hash, 2, vec![call.clone()]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();

            let receipt = chain.get_tx_receipt(&call.hash).unwrap();
            assert!(!receipt.success);
            assert!(receipt.gas_used > 21_000);
            assert!(receipt.logs.is_empty());
            // Charged for the gas used, not the whole fee.
            let (charged, _, _) = paid(&chain, &[&call]);
            assert!(charged < FEE);
            assert_eq!(chain.get_balance(alice), balance_before - charged);
            assert_eq!(chain.get_nonce(alice), 2);
            assert_eq!(chain.get_balance(contract), 0);
            assert_eq!(slot_0(&chain, contract), None);
            assert_eq!(chain.latest_block_number(), 2);

            // The chain goes on: the next nonce is accepted.
            let next = transfer(&ALICE, RECEIVER, 100, 2);
            let block3 = block_on_top(block2.hash, 3, vec![next]);
            block_on(chain.add_block_unchecked(block3)).unwrap();
            assert_eq!(chain.get_balance(RECEIVER), 100);
        }

        /// EVM-6 (SPEC.md): below Fork 6 the EVM runs only for a transaction with
        /// data. Value sent to a contract with no data is a native transfer: the
        /// contract's code does not run and the sender pays 21,000 gas.
        #[test]
        fn test_value_sent_to_a_contract_without_data_does_not_run_its_code() {
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let deploy = evm_transaction(&ALICE, Address::zero(), 0, 0, creation_code(&COUNTER));
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let contract = Address(
                chain
                    .get_tx_receipt(&deploy.hash)
                    .unwrap()
                    .contract_address
                    .unwrap(),
            );

            let plain = transfer(&ALICE, contract, 5, 1);
            let block2 = block_on_top(block1.hash, 2, vec![plain.clone()]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();
            let receipt = chain.get_tx_receipt(&plain.hash).unwrap();
            assert!(receipt.success);
            assert_eq!(receipt.gas_used, 21_000);
            assert_eq!(chain.get_balance(contract), 5);
            assert_eq!(slot_0(&chain, contract), None, "the counter did not run");

            // The same contract called with data runs.
            let call = evm_transaction(&ALICE, contract, 0, 2, vec![0u8; 4]);
            let block3 = block_on_top(block2.hash, 3, vec![call]);
            block_on(chain.add_block_unchecked(block3)).unwrap();
            assert_eq!(slot_0(&chain, contract), Some(word(1)));
        }

        /// EVM-6 (SPEC.md): from Fork 6 on, value sent to a contract without data runs
        /// its code, as on Ethereum. With only a plain transfer's gas the code runs out
        /// of it: the transfer fails, pays its gas, and the value stays with the sender.
        #[test]
        fn test_value_sent_to_a_contract_runs_its_code_from_fork6() {
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_forks(
                ForkSchedule::for_chain(crate::types::DEFAULT_CHAIN_ID + 1, Some(1), Some(3), None)
                    .unwrap(),
            );
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let deploy = evm_transaction(&ALICE, Address::zero(), 0, 0, creation_code(&COUNTER));
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let contract = Address(
                chain
                    .get_tx_receipt(&deploy.hash)
                    .unwrap()
                    .contract_address
                    .unwrap(),
            );
            assert!(!chain.transfer_runs_code(contract, 2));
            assert!(chain.transfer_runs_code(contract, 3));
            assert!(!chain.transfer_runs_code(Address([0x77; 20]), 3));

            // Block 2 is below Fork 6: a native transfer, the counter does not run.
            let below = transfer(&ALICE, contract, 5, 1);
            let block2 = block_on_top(block1.hash, 2, vec![below.clone()]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();
            assert_eq!(chain.get_tx_receipt(&below.hash).unwrap().gas_used, 21_000);
            assert_eq!(chain.get_balance(contract), 5);
            assert_eq!(slot_0(&chain, contract), None);

            // Block 3 is under Fork 6: the counter runs and needs more than 21,000.
            let short = transfer(&ALICE, contract, 5, 2);
            let block3 = block_on_top(block2.hash, 3, vec![short.clone()]);
            block_on(chain.add_block_unchecked(block3.clone())).unwrap();
            let receipt = chain.get_tx_receipt(&short.hash).unwrap();
            assert!(!receipt.success);
            assert_eq!(receipt.gas_used, 21_000);
            assert_eq!(chain.get_balance(contract), 5);
            assert_eq!(slot_0(&chain, contract), None);
            assert_eq!(chain.get_nonce(alice), 3);

            // With gas for the code: the value moves and the counter counts.
            let paid_for = evm_transaction(&ALICE, contract, 5, 3, vec![]);
            let block4 = block_on_top(block3.hash, 4, vec![paid_for.clone()]);
            block_on(chain.add_block_unchecked(block4)).unwrap();
            let receipt = chain.get_tx_receipt(&paid_for.hash).unwrap();
            assert!(receipt.success);
            assert!(receipt.gas_used > 21_000);
            assert_eq!(chain.get_balance(contract), 10);
            assert_eq!(slot_0(&chain, contract), Some(word(1)));
        }

        /// EVM-7 (SPEC.md): from Fork 5 on, data sent to an address without code runs
        /// as on Ethereum. The value moves and the data is charged for. Below it the
        /// transaction is skipped. A precompile has no code either.
        #[test]
        fn test_data_sent_to_a_plain_address_runs_from_fork5() {
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_forks(
                ForkSchedule::for_chain(crate::types::DEFAULT_CHAIN_ID + 1, Some(2), None, None)
                    .unwrap(),
            );
            let alice = address_of(&ALICE);
            let plain = Address([0x77; 20]);
            chain.set_balance(alice, 10 * FEE).unwrap();

            // Block 1 is below the fork: skipped, so nothing changes.
            let memo = evm_transaction(&ALICE, plain, 5, 0, vec![1, 0]);
            let block1 = block_on_top(genesis.hash, 1, vec![memo.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            assert!(chain.get_tx_receipt(&memo.hash).is_none());
            assert_eq!(chain.get_balance(alice), 10 * FEE);
            assert_eq!(chain.get_nonce(alice), 0);
            assert_eq!(chain.get_balance(plain), 0);

            // Block 2 is under Fork 5: 21,000 gas, 16 for the one and 4 for the zero.
            let block2 = block_on_top(block1.hash, 2, vec![memo.clone()]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();
            let receipt = chain.get_tx_receipt(&memo.hash).unwrap();
            assert!(receipt.success);
            assert_eq!(receipt.gas_used, 21_020);
            let (charged, _, _) = paid(&chain, &[&memo]);
            assert_eq!(chain.get_balance(alice), 10 * FEE - 5 - charged);
            assert_eq!(chain.get_nonce(alice), 1);
            assert_eq!(chain.get_balance(plain), 5);

            // Too little gas for the data: charged for it all, and the value stays.
            let short = Transaction::with_data(alice, plain, 5, FEE, 1, vec![1, 0], 21_019)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(&ALICE);
            // The identity precompile: 15 gas and 3 for its one word.
            let mut identity = [0u8; 20];
            identity[19] = 4;
            let precompile = evm_transaction(&ALICE, Address(identity), 0, 2, vec![1, 0]);
            let block3 = block_on_top(block2.hash, 3, vec![short.clone(), precompile.clone()]);
            block_on(chain.add_block_unchecked(block3)).unwrap();
            let receipt = chain.get_tx_receipt(&short.hash).unwrap();
            assert!(!receipt.success);
            assert_eq!(receipt.gas_used, 21_019);
            assert_eq!(chain.get_balance(plain), 5);
            let receipt = chain.get_tx_receipt(&precompile.hash).unwrap();
            assert!(receipt.success);
            assert_eq!(receipt.gas_used, 21_020 + 18);
            assert_eq!(chain.get_nonce(alice), 3);
        }

        /// EVM-8 (SPEC.md): from Fork 5 on, GASPRICE is the price the sender pays for a
        /// signature type with a surcharge too. Below it the whole fee was divided by
        /// the gas limit without the surcharge, so contracts saw a higher price.
        #[test]
        fn test_gasprice_with_a_surcharge_is_the_price_paid_from_fork5() {
            use crate::consensus::forks::ForkSchedule;
            // GASPRICE, PUSH1 0, SSTORE, STOP
            const STORE_GASPRICE: [u8; 5] = [0x3a, 0x60, 0x00, 0x55, 0x00];
            const PRICE: u128 = 3 * BASE_FEE;
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_forks(
                ForkSchedule::for_chain(crate::types::DEFAULT_CHAIN_ID + 1, Some(3), None, None)
                    .unwrap(),
            );
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let account = crate::pqc::PqAccount::new_ml_dsa_87();

            let deploy = evm_transaction(
                &ALICE,
                Address::zero(),
                0,
                0,
                creation_code(&STORE_GASPRICE),
            );
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let contract = Address(
                chain
                    .get_tx_receipt(&deploy.hash)
                    .unwrap()
                    .contract_address
                    .unwrap(),
            );

            let gas_limit = 200_000u64;
            let fee = PRICE * u128::from(gas_limit);
            chain.set_balance(account.address(), 10 * fee).unwrap();
            let mut parent = block1.hash;
            // (number, priority fee, price paid). Block 2 is below the fork.
            let cases = [
                (2, None, PRICE),
                (3, None, PRICE),
                (4, Some(7), BASE_FEE + 7),
            ];
            for (number, tip, paid) in cases {
                let mut call = Transaction::with_data(
                    account.address(),
                    contract,
                    0,
                    fee,
                    number - 2,
                    vec![0u8; 4],
                    gas_limit,
                );
                call.max_priority_fee_per_gas = tip;
                call.max_fee_per_gas = tip.map(|_| PRICE);
                let call = call
                    .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                    .sign_pq(&account)
                    .unwrap();
                let surcharge = crate::blockchain::signature_surcharge(&call);
                assert!(surcharge > 0);
                let block = block_on_top(parent, number, vec![call.clone()]);
                parent = block.hash;
                block_on(chain.add_block_unchecked(block)).unwrap();

                let receipt = chain.get_tx_receipt(&call.hash).unwrap();
                assert!(receipt.success);
                assert_eq!(receipt.effective_gas_price, paid);
                let seen = if number == 2 {
                    fee / u128::from(gas_limit - surcharge)
                } else {
                    paid
                };
                assert_eq!(seen > paid, number == 2);
                let mut expected = vec![0u8; 16];
                expected.extend_from_slice(&seen.to_be_bytes());
                assert_eq!(slot_0(&chain, contract), Some(expected), "block {number}");
            }
        }

        /// TX-12 (SPEC.md): a native transfer to the zero address takes the value from
        /// the sender and credits nobody, so it leaves the supply. It is not counted in
        /// the burned fees.
        #[test]
        fn test_native_transfer_to_the_zero_address_destroys_the_value() {
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let burned_before = chain.get_total_fees_burned();

            let tx = transfer(&ALICE, Address::zero(), 1_000, 0);
            let block1 = block_on_top(genesis.hash, 1, vec![tx.clone()]);
            block_on(chain.add_block_unchecked(block1)).unwrap();

            let (charged, _, fee_burn) = paid(&chain, &[&tx]);
            assert!(chain.get_tx_receipt(&tx.hash).unwrap().success);
            assert_eq!(chain.get_balance(alice), 10 * FEE - 1_000 - charged);
            assert_eq!(chain.get_balance(Address::zero()), 0);
            assert_eq!(chain.get_total_fees_burned(), burned_before + fee_burn);
        }

        /// Runtime code: with a zero first calldata word store 42 in slot 0, otherwise
        /// SELFDESTRUCT to the caller. PUSH1 0, CALLDATALOAD, PUSH1 12, JUMPI,
        /// PUSH1 42, PUSH1 0, SSTORE, STOP, JUMPDEST, CALLER, SELFDESTRUCT
        const STORE_OR_SELFDESTRUCT: [u8; 15] = [
            0x60, 0x00, 0x35, 0x60, 0x0c, 0x57, 0x60, 0x2a, 0x60, 0x00, 0x55, 0x00, 0x5b, 0x33,
            0xff,
        ];

        fn code_at(chain: &Blockchain, contract: Address) -> Vec<u8> {
            chain
                .evm_executor()
                .unwrap()
                .get_contract_code(contract)
                .unwrap_or_default()
        }

        /// EIP-6780 (H-1): SELFDESTRUCT of a contract created in an earlier
        /// transaction sends its balance and leaves code, storage and nonce alone.
        /// The block touches none of the contract's 20,000 slots: under Shanghai
        /// rules it rewrote every one of them for a fixed gas cost.
        #[test]
        fn test_selfdestruct_keeps_a_contract_created_earlier() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();

            let deploy = evm_transaction(
                &ALICE,
                Address::zero(),
                0,
                0,
                deploy_code(&STORE_OR_SELFDESTRUCT),
            );
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let receipt = chain.get_tx_receipt(&deploy.hash).unwrap();
            let contract = Address(receipt.contract_address.unwrap());

            let store = evm_transaction(&ALICE, contract, 0, 1, vec![0u8; 32]);
            let block2 = block_on_top(block1.hash, 2, vec![store.clone()]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();
            assert_eq!(slot_0(&chain, contract), Some(word(42)));

            let db = chain.database().unwrap();
            let mut batch = db.begin_batch();
            for i in 1..=20_000u32 {
                let mut key = [0u8; 32];
                key[28..].copy_from_slice(&i.to_be_bytes());
                batch.put_storage(&contract, &key, &word(1));
            }
            db.commit_batch(batch).unwrap();

            // The call sends 7 along; SELFDESTRUCT sends it on to the caller.
            let destroy = evm_transaction(&ALICE, contract, 7, 2, word(1));
            let block3 = block_on_top(block2.hash, 3, vec![destroy.clone()]);
            block_on(chain.add_block_unchecked(block3.clone())).unwrap();
            assert!(chain.get_tx_receipt(&destroy.hash).unwrap().success);
            assert_eq!(code_at(&chain, contract), STORE_OR_SELFDESTRUCT.to_vec());
            assert_eq!(slot_0(&chain, contract), Some(word(42)));
            assert_eq!(chain.get_nonce(contract), 1);
            assert_eq!(chain.get_balance(contract), 0);
            assert_eq!(db.contract_storage_keys(&contract).len(), 20_001);
            let undo = chain.get_block_undo(&block3.hash).unwrap();
            assert!(undo.storage.is_empty());
            assert!(undo.code.is_empty());
        }

        /// EIP-6780: a contract created in an earlier transaction that names itself
        /// as the SELFDESTRUCT target keeps its balance; Shanghai burned it.
        #[test]
        fn test_selfdestruct_to_itself_keeps_the_balance() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_balance(address_of(&ALICE), 10 * FEE).unwrap();

            // Runtime: ADDRESS, SELFDESTRUCT. Deployed with 5.
            let runtime = [0x30, 0xff];
            let deploy = evm_transaction(&ALICE, Address::zero(), 5, 0, creation_code(&runtime));
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let contract = Address(
                chain
                    .get_tx_receipt(&deploy.hash)
                    .unwrap()
                    .contract_address
                    .unwrap(),
            );
            assert_eq!(chain.get_balance(contract), 5);

            let call = evm_transaction(&ALICE, contract, 0, 1, Vec::new());
            let block2 = block_on_top(block1.hash, 2, vec![call.clone()]);
            block_on(chain.add_block_unchecked(block2)).unwrap();
            assert!(chain.get_tx_receipt(&call.hash).unwrap().success);
            assert_eq!(chain.get_balance(contract), 5);
            assert_eq!(code_at(&chain, contract), runtime.to_vec());
        }

        /// EIP-6780: a contract that runs SELFDESTRUCT in the transaction that
        /// creates it is deleted, storage written by its init code included, and
        /// its balance goes to the target. Undoing the block leaves nothing behind.
        #[test]
        fn test_contract_destroyed_in_its_creating_transaction_is_deleted() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let contract = chain
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 0);

            // Init code: PUSH1 42, PUSH1 0, SSTORE, CALLER, SELFDESTRUCT. Sent 5.
            let init = vec![0x60, 0x2a, 0x60, 0x00, 0x55, 0x33, 0xff];
            let deploy = evm_transaction(&ALICE, Address::zero(), 5, 0, init);
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            assert!(chain.get_tx_receipt(&deploy.hash).unwrap().success);
            assert!(code_at(&chain, contract).is_empty());
            assert_eq!(slot_0(&chain, contract), None);
            assert_eq!(chain.get_nonce(contract), 0);
            assert_eq!(chain.get_balance(contract), 0);
            let db = chain.database().unwrap();
            assert!(db.contract_storage_keys(&contract).is_empty());

            block_on(chain.undo_block(&block1.hash)).unwrap();
            assert_eq!(chain.get_nonce(alice), 0);
            assert!(db.contract_storage_keys(&contract).is_empty());
        }

        /// Runtime code: CREATE2 with salt 0 and the calldata as init code, then
        /// store the new address (zero on failure) in slot 0.
        /// CALLDATASIZE, PUSH1 0, PUSH1 0, CALLDATACOPY, PUSH1 0, CALLDATASIZE,
        /// PUSH1 0, PUSH1 0, CREATE2, PUSH1 0, SSTORE, STOP
        const CREATE2_FACTORY: [u8; 18] = [
            0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x60, 0x00, 0x36, 0x60, 0x00, 0x60, 0x00, 0xf5,
            0x60, 0x00, 0x55, 0x00,
        ];

        /// A call to the factory with a million gas. A CREATE2 that collides uses
        /// all the gas it was given, and 1/64 of 200,000 is too little for the
        /// SSTORE that follows.
        fn factory_call(factory: Address, nonce: u64, init: Vec<u8>) -> Transaction {
            Transaction::with_data(
                address_of(&ALICE),
                factory,
                0,
                5 * FEE,
                nonce,
                init,
                1_000_000,
            )
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign(&ALICE)
        }

        /// Deploy `CREATE2_FACTORY` (nonce 0), then have it create `init` (nonce 1).
        /// Returns the last block, the factory's address and the child's address.
        fn factory_creates(
            chain: &mut Blockchain,
            genesis: &Block,
            init: &[u8],
        ) -> (Block, Address, Address) {
            let deploy =
                evm_transaction(&ALICE, Address::zero(), 0, 0, deploy_code(&CREATE2_FACTORY));
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let factory = Address(
                chain
                    .get_tx_receipt(&deploy.hash)
                    .unwrap()
                    .contract_address
                    .unwrap(),
            );

            let create = evm_transaction(&ALICE, factory, 0, 1, init.to_vec());
            let block2 = block_on_top(block1.hash, 2, vec![create.clone()]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();
            assert!(chain.get_tx_receipt(&create.hash).unwrap().success);
            let slot = slot_0(chain, factory).expect("CREATE2 succeeded");
            (block2, factory, Address(slot[12..].try_into().unwrap()))
        }

        /// H-1's loop: a CREATE2 child that self-destructs in a later transaction
        /// keeps its code under EIP-6780, so creating it again at the same address
        /// fails instead of clearing its storage again.
        #[test]
        fn test_create2_cannot_recreate_a_self_destructed_contract() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_balance(address_of(&ALICE), 20 * FEE).unwrap();
            // Child runtime: CALLER, SELFDESTRUCT.
            let init = deploy_code(&[0x33, 0xff]);
            let (block2, factory, child) = factory_creates(&mut chain, &genesis, &init);
            assert_eq!(code_at(&chain, child), vec![0x33, 0xff]);

            let destroy = evm_transaction(&ALICE, child, 0, 2, Vec::new());
            let again = factory_call(factory, 3, init);
            let block3 = block_on_top(block2.hash, 3, vec![destroy.clone(), again.clone()]);
            block_on(chain.add_block_unchecked(block3)).unwrap();
            assert!(chain.get_tx_receipt(&destroy.hash).unwrap().success);
            assert!(chain.get_tx_receipt(&again.hash).unwrap().success);
            // CREATE2 returned zero, and a zero slot is not stored.
            assert_eq!(slot_0(&chain, factory), None);
            assert_eq!(code_at(&chain, child), vec![0x33, 0xff]);
        }

        /// EIP-7610 holds by construction: a child whose init code writes storage
        /// and deploys no code has nonce 1, so CREATE2 onto it again fails and its
        /// storage stays.
        #[test]
        fn test_create2_cannot_recreate_an_account_with_storage() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_balance(address_of(&ALICE), 20 * FEE).unwrap();
            // Child init code: PUSH1 42, PUSH1 0, SSTORE, STOP (no runtime code).
            let init = vec![0x60, 0x2a, 0x60, 0x00, 0x55, 0x00];
            let (block2, factory, child) = factory_creates(&mut chain, &genesis, &init);
            assert!(code_at(&chain, child).is_empty());
            assert_eq!(chain.get_nonce(child), 1);
            assert_eq!(slot_0(&chain, child), Some(word(42)));

            let again = factory_call(factory, 2, init);
            let block3 = block_on_top(block2.hash, 3, vec![again.clone()]);
            block_on(chain.add_block_unchecked(block3)).unwrap();
            assert!(chain.get_tx_receipt(&again.hash).unwrap().success);
            assert_eq!(slot_0(&chain, factory), None);
            assert_eq!(slot_0(&chain, child), Some(word(42)));
        }

        /// Writing zero to a slot removes it from storage, and undoing the block
        /// puts the old value back.
        #[test]
        fn test_zero_slot_is_removed() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            chain.set_balance(address_of(&ALICE), 10 * FEE).unwrap();
            // Runtime: store the first calldata word in slot 0.
            // PUSH1 0, CALLDATALOAD, PUSH1 0, SSTORE, STOP
            let runtime = [0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00];
            let deploy = evm_transaction(&ALICE, Address::zero(), 0, 0, creation_code(&runtime));
            let block1 = block_on_top(genesis.hash, 1, vec![deploy.clone()]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let contract = Address(
                chain
                    .get_tx_receipt(&deploy.hash)
                    .unwrap()
                    .contract_address
                    .unwrap(),
            );

            let write = evm_transaction(&ALICE, contract, 0, 1, word(42));
            let block2 = block_on_top(block1.hash, 2, vec![write]);
            block_on(chain.add_block_unchecked(block2.clone())).unwrap();
            assert_eq!(slot_0(&chain, contract), Some(word(42)));

            let clear = evm_transaction(&ALICE, contract, 0, 2, word(0));
            let block3 = block_on_top(block2.hash, 3, vec![clear]);
            block_on(chain.add_block_unchecked(block3.clone())).unwrap();
            assert_eq!(slot_0(&chain, contract), None);
            let db = chain.database().unwrap();
            assert!(db.contract_storage_keys(&contract).is_empty());

            block_on(chain.undo_block(&block3.hash)).unwrap();
            assert_eq!(slot_0(&chain, contract), Some(word(42)));
        }

        /// A block on `parents` committing `state_root` (H-2), with `coinbase` so two
        /// blocks on the same parents differ.
        fn block_with_root(
            parents: Vec<Hash>,
            number: u64,
            state_root: Hash,
            coinbase: Address,
        ) -> Block {
            let mut header = BlockHeader::new(parents, number, StreamType::StreamA, 4, BASE_FEE);
            header.coinbase = coinbase;
            header.state_root = state_root;
            built(Block::new(header, vec![]))
        }

        /// The accept path with the state root checked: what `add_block_unchecked`
        /// runs, without exempting the block.
        fn add_checked(chain: &mut Blockchain, block: Block) -> crate::error::BlockchainResult<()> {
            block_on(chain.add_block_impl(block, crate::blockchain::LocalCheck::Unchecked))
        }

        fn digest_after(chain: &Blockchain, block: &Block) -> Hash {
            chain.get_block_undo(&block.hash).unwrap().state_digest
        }

        /// H-2: a block whose selected parent is the applied tip must declare that
        /// parent's state digest. One with a wrong digest is stored but never followed;
        /// the right one, which the miner reads from `expected_state_root`, is applied.
        #[test]
        fn test_state_root_checked_on_arrival() {
            let genesis = genesis_block();
            let mut chain = test_chain(None, &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let a1 = block_on_top(genesis.hash, 1, vec![transfer(&ALICE, RECEIVER, 100, 0)]);
            block_on(chain.add_block_unchecked(a1.clone())).unwrap();
            let expected = digest_after(&chain, &a1);
            assert_ne!(expected, digest_after(&chain, &genesis));
            assert_eq!(chain.expected_state_root(&[a1.hash]), Some(expected));

            let wrong = block_with_root(vec![a1.hash], 2, Hash([7u8; 32]), COINBASE);
            add_checked(&mut chain, wrong.clone()).unwrap();
            assert!(chain.get_block_by_hash(&wrong.hash).is_some());
            assert!(chain.get_block_undo(&wrong.hash).is_none());
            assert_eq!(chain.applied.last(), Some(a1.hash));
            assert_eq!(chain.ranked_tips(4), vec![a1.hash]);
            assert_eq!(chain.expected_state_root(&[a1.hash]), Some(expected));

            let right = block_with_root(vec![a1.hash], 2, expected, COINBASE);
            add_checked(&mut chain, right.clone()).unwrap();
            assert!(chain.get_block_undo(&right.hash).is_some());
            assert_eq!(chain.applied.last(), Some(right.hash));
        }

        /// H-2: the digest depends on the order state is built in, not on the order
        /// blocks arrive in: two chains given the same blocks in different orders
        /// agree.
        #[test]
        fn test_state_digest_does_not_depend_on_arrival_order() {
            let genesis = genesis_block();
            let left = block_with_root(vec![genesis.hash], 1, Hash::default(), COINBASE);
            let right = block_with_root(vec![genesis.hash], 1, Hash::default(), RECEIVER);
            let merge = block_on_parents(vec![left.hash, right.hash], 2, vec![]);

            let digest = |blocks: [&Block; 3]| {
                let mut chain = test_chain(None, &genesis);
                for block in blocks {
                    block_on(chain.add_block_unchecked(block.clone())).unwrap();
                }
                assert_eq!(chain.applied.last(), Some(merge.hash));
                digest_after(&chain, &merge)
            };
            assert_eq!(
                digest([&left, &right, &merge]),
                digest([&right, &left, &merge])
            );
        }

        /// H-2: a block whose selected parent is on a side branch is checked when
        /// state reaches it. A wrong state root there disqualifies the block and
        /// every block built on it, and state goes back to a qualified tip.
        #[test]
        fn test_wrong_state_root_on_a_side_branch_is_disqualified() {
            let genesis = genesis_block();
            let mut chain = test_chain(None, &genesis);
            let root = digest_after(&chain, &genesis);
            let a1 = block_with_root(vec![genesis.hash], 1, root, COINBASE);
            add_checked(&mut chain, a1.clone()).unwrap();
            let a2 = block_with_root(vec![a1.hash], 2, digest_after(&chain, &a1), COINBASE);
            add_checked(&mut chain, a2.clone()).unwrap();

            // s1 is lighter than a2: stored, not applied. s2 (wrong root) and s3 make
            // the side branch heavier, so state moves to it and reaches s2.
            let s1 = block_with_root(vec![genesis.hash], 1, root, RECEIVER);
            add_checked(&mut chain, s1.clone()).unwrap();
            let s2 = block_with_root(vec![s1.hash], 2, Hash([9u8; 32]), RECEIVER);
            add_checked(&mut chain, s2.clone()).unwrap();
            let s3 = block_with_root(vec![s2.hash], 3, Hash::default(), RECEIVER);
            add_checked(&mut chain, s3.clone()).unwrap();

            chain.with_dag(|dag| {
                assert!(dag.is_disqualified(&s2.hash));
                assert!(dag.is_disqualified(&s3.hash));
                assert!(!dag.is_disqualified(&s1.hash));
                assert_eq!(dag.best_tip(), Some(a2.hash));
                // s1 is good, so a miner can still merge it.
                assert_eq!(dag.ranked_tips(4), vec![a2.hash, s1.hash]);
            });
            // State went back to a2 in the same call, not with the next block.
            assert!(!chain.needs_resync);
            assert_eq!(chain.applied.last(), Some(a2.hash));
            assert!(chain.get_block_undo(&s2.hash).is_none());
            assert!(chain.get_block_undo(&s3.hash).is_none());
            assert_eq!(
                chain.expected_state_root(&[a2.hash]),
                Some(digest_after(&chain, &a2))
            );
        }

        /// H-2: a block with a wrong state root on top of the best block does not hide
        /// that block from the miner, also when there is a lighter side tip. The miner
        /// can build on it, and merges the side tip.
        #[test]
        fn test_wrong_state_root_beside_a_side_tip_leaves_the_miner_a_parent() {
            let genesis = genesis_block();
            let mut chain = test_chain(None, &genesis);
            let root = digest_after(&chain, &genesis);
            let a1 = block_with_root(vec![genesis.hash], 1, root, COINBASE);
            add_checked(&mut chain, a1.clone()).unwrap();
            let a2 = block_with_root(vec![a1.hash], 2, digest_after(&chain, &a1), COINBASE);
            add_checked(&mut chain, a2.clone()).unwrap();
            let side = block_with_root(vec![genesis.hash], 1, root, RECEIVER);
            add_checked(&mut chain, side.clone()).unwrap();
            let wrong = block_with_root(vec![a2.hash], 3, Hash([7u8; 32]), RECEIVER);
            add_checked(&mut chain, wrong.clone()).unwrap();

            let parents = chain.mergeable_parents(&chain.ranked_tips(4));
            assert_eq!(parents, vec![a2.hash, side.hash]);
            let root = chain.expected_state_root(&parents);
            assert_eq!(root, Some(digest_after(&chain, &a2)));
            let next = block_with_root(parents, 3, root.unwrap(), COINBASE);
            add_checked(&mut chain, next.clone()).unwrap();
            assert_eq!(chain.applied.last(), Some(next.hash));
            assert_eq!(chain.ranked_tips(4), vec![next.hash]);
        }

        /// H-2: a block with a wrong state root may arrive on the applied chain or on a
        /// side branch, depending on the order. Both chains end in the same state, also
        /// when a later block merges it.
        #[test]
        fn test_wrong_state_root_is_handled_alike_in_any_arrival_order() {
            let genesis = genesis_block();
            let mut early = test_chain(None, &genesis);
            let root = digest_after(&early, &genesis);
            let a1 = block_with_root(vec![genesis.hash], 1, root, COINBASE);
            add_checked(&mut early, a1.clone()).unwrap();
            let a2 = block_with_root(vec![a1.hash], 2, digest_after(&early, &a1), COINBASE);
            add_checked(&mut early, a2.clone()).unwrap();
            let a3 = block_with_root(vec![a2.hash], 3, digest_after(&early, &a2), COINBASE);
            add_checked(&mut early, a3.clone()).unwrap();

            // The side branch is lighter, so this chain stores s2 and can merge it.
            let s1 = block_with_root(vec![genesis.hash], 1, root, RECEIVER);
            add_checked(&mut early, s1.clone()).unwrap();
            let s2 = block_with_root(vec![s1.hash], 2, Hash([9u8; 32]), RECEIVER);
            add_checked(&mut early, s2.clone()).unwrap();
            let parents = vec![a3.hash, s2.hash];
            let merge = block_with_root(parents, 4, digest_after(&early, &a3), COINBASE);
            add_checked(&mut early, merge.clone()).unwrap();
            assert_eq!(early.applied.last(), Some(merge.hash));

            // This chain has s1 as its tip when s2 arrives.
            let mut late = test_chain(None, &genesis);
            add_checked(&mut late, s1).unwrap();
            let _ = add_checked(&mut late, s2);
            for block in [a1, a2, a3, merge.clone()] {
                add_checked(&mut late, block).unwrap();
            }
            assert_eq!(late.applied, early.applied);
            assert_eq!(digest_after(&late, &merge), digest_after(&early, &merge));
        }

        /// Which blocks are disqualified is not stored. A restart meets every branch
        /// with a wrong state root again, and skips them all however many there are.
        #[test]
        fn test_resume_skips_many_branches_with_wrong_state_roots() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let (a2, bad) = {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                let root = digest_after(&chain, &genesis);
                let a1 = block_with_root(vec![genesis.hash], 1, root, COINBASE);
                add_checked(&mut chain, a1.clone()).unwrap();
                let a2 = block_with_root(vec![a1.hash], 2, digest_after(&chain, &a1), COINBASE);
                add_checked(&mut chain, a2.clone()).unwrap();
                let s1 = block_with_root(vec![genesis.hash], 1, root, RECEIVER);
                add_checked(&mut chain, s1.clone()).unwrap();
                let mut bad = Vec::new();
                for n in 0..crate::blockchain::MAX_WRONG_ROOT_RETRIES as u8 + 2 {
                    let s2 = block_with_root(vec![s1.hash], 2, Hash([100 + n; 32]), RECEIVER);
                    add_checked(&mut chain, s2.clone()).unwrap();
                    let s3 = block_with_root(vec![s2.hash], 3, Hash::default(), RECEIVER);
                    add_checked(&mut chain, s3).unwrap();
                    bad.push(s2.hash);
                }
                assert_eq!(chain.applied.last(), Some(a2.hash));
                (a2, bad)
            };

            let db = reopen(dir.path());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            block_on(chain.resume()).unwrap();
            assert!(!chain.needs_resync);
            assert_eq!(chain.applied.last(), Some(a2.hash));
            chain.with_dag(|dag| assert!(bad.iter().all(|hash| dag.is_disqualified(hash))));
        }

        /// A disqualified block can outweigh the chain the node followed instead, and
        /// after a restart, which forgets it was disqualified, rank first again. Once
        /// that chain has grown past `MAX_REORG_UNDO` blocks above it, reaching it would
        /// undo more than a running node ever does, so the restart skips it.
        #[test]
        fn test_resume_skips_a_best_tip_too_deep_to_reach() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let (tip, heavy) = {
                let mut chain = test_chain(Some(dir.path()), &genesis);
                let root = digest_after(&chain, &genesis);
                let a1 = block_with_root(vec![genesis.hash], 1, root, COINBASE);
                add_checked(&mut chain, a1.clone()).unwrap();
                // Stream B: one block outweighs every block after it.
                let mut header =
                    BlockHeader::new(vec![a1.hash], 2, StreamType::StreamB, 4, BASE_FEE);
                header.coinbase = RECEIVER;
                header.state_root = Hash([7u8; 32]);
                let heavy = built(Block::new(header, vec![]));
                add_checked(&mut chain, heavy.clone()).unwrap();
                chain.with_dag(|dag| assert!(dag.is_disqualified(&heavy.hash)));
                let mut tip = a1;
                for number in 2..=crate::blockchain::MAX_REORG_UNDO as u64 + 5 {
                    let root = digest_after(&chain, &tip);
                    let next = block_with_root(vec![tip.hash], number, root, COINBASE);
                    add_checked(&mut chain, next.clone()).unwrap();
                    tip = next;
                }
                assert_eq!(chain.applied.last(), Some(tip.hash));
                (tip, heavy)
            };

            let db = reopen(dir.path());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            chain.with_dag(|dag| assert_eq!(dag.best_tip(), Some(heavy.hash)));
            block_on(chain.resume()).unwrap();
            assert!(!chain.needs_resync);
            assert_eq!(chain.applied.last(), Some(tip.hash));
            chain.with_dag(|dag| assert!(dag.is_disqualified(&heavy.hash)));
        }

        const SIDE_MINER: Address = Address([0x51; 20]);
        const WRONG_MINER: Address = Address([0x52; 20]);
        const RIGHT_MINER: Address = Address([0x53; 20]);

        /// `block_with_root` with transactions, made under the rules `forks` gives
        /// its number.
        fn ruled_block(
            forks: crate::consensus::forks::ForkSchedule,
            parents: Vec<Hash>,
            number: u64,
            state_root: Hash,
            coinbase: Address,
            txs: Vec<Transaction>,
        ) -> Block {
            let mut header = BlockHeader::new(parents, number, StreamType::StreamA, 4, BASE_FEE);
            header.coinbase = coinbase;
            header.state_root = state_root;
            header.hash_version = forks.rules_version(number);
            built(Block::new(header, txs))
        }

        fn forked_chain(
            dir: Option<&std::path::Path>,
            genesis: &Block,
            forks: crate::consensus::forks::ForkSchedule,
        ) -> Blockchain {
            let mut chain = test_chain(dir, genesis);
            chain.set_forks(forks);
            chain.set_balance(address_of(&ALICE), 10 * FEE).unwrap();
            chain
        }

        /// Blocks a1, a2, a3 on genesis; s1 on genesis; two blocks on s1, one
        /// declaring a wrong state root (with a transfer of 100 to `RECEIVER`) and
        /// one the right root; and c on a3 merging all three. s1's selected parent
        /// is on c's chain, the other two's (s1) is not. In that order.
        fn off_chain_merge(
            genesis: &Block,
            forks: crate::consensus::forks::ForkSchedule,
        ) -> Vec<Block> {
            let mut main = forked_chain(None, genesis, forks);
            let root = digest_after(&main, genesis);
            let mut chain_blocks = Vec::new();
            let mut parent = genesis.clone();
            for number in 1..=3 {
                let root = digest_after(&main, &parent);
                let block = ruled_block(forks, vec![parent.hash], number, root, COINBASE, vec![]);
                add_checked(&mut main, block.clone()).unwrap();
                chain_blocks.push(block.clone());
                parent = block;
            }
            let mut side = forked_chain(None, genesis, forks);
            let s1 = ruled_block(forks, vec![genesis.hash], 1, root, SIDE_MINER, vec![]);
            add_checked(&mut side, s1.clone()).unwrap();
            let pay = transfer(&ALICE, RECEIVER, 100, 0);
            let wrong = ruled_block(
                forks,
                vec![s1.hash],
                2,
                Hash([9u8; 32]),
                WRONG_MINER,
                vec![pay],
            );
            let right_root = digest_after(&side, &s1);
            let right = ruled_block(forks, vec![s1.hash], 2, right_root, RIGHT_MINER, vec![]);
            let parents = vec![parent.hash, wrong.hash, right.hash];
            let c = ruled_block(
                forks,
                parents,
                4,
                digest_after(&main, &parent),
                COINBASE,
                vec![],
            );
            chain_blocks.extend([s1, wrong, right, c]);
            chain_blocks
        }

        fn reward(number: u64) -> u128 {
            crate::mining::get_block_reward(number, StreamType::StreamA)
        }

        const IDAG: u128 = 1_000_000_000_000_000_000;

        /// `forked_chain` with one genesis allocation, which leaves `room` under the
        /// supply cap.
        fn capped_chain(
            dir: Option<&std::path::Path>,
            genesis: &Block,
            forks: crate::consensus::forks::ForkSchedule,
            room: u128,
        ) -> Blockchain {
            let mut chain = forked_chain(dir, genesis, forks);
            chain
                .apply_genesis_allocations(&[crate::types::GenesisAllocation {
                    address: "0x6100000000000000000000000000000000000061".to_string(),
                    balance: crate::mining::MAX_SUPPLY - room,
                    public_key: String::new(),
                    signature: String::new(),
                }])
                .unwrap();
            chain
        }

        /// Add `count` blocks paying `miner` to a new chain, each on the last from
        /// `genesis` on. The last holds a transfer.
        fn capped_branch(
            genesis: &Block,
            forks: crate::consensus::forks::ForkSchedule,
            room: u128,
            miner: Address,
            count: u64,
        ) -> (Blockchain, Vec<Block>) {
            let mut chain = capped_chain(None, genesis, forks, room);
            let mut blocks = vec![genesis.clone()];
            for number in 1..=count {
                let parent = blocks.last().unwrap();
                let root = digest_after(&chain, parent);
                let txs = if number == count {
                    vec![transfer(&ALICE, RECEIVER, 100, 0)]
                } else {
                    vec![]
                };
                let block = ruled_block(forks, vec![parent.hash], number, root, miner, txs);
                add_checked(&mut chain, block.clone()).unwrap();
                blocks.push(block);
            }
            blocks.remove(0);
            (chain, blocks)
        }

        /// RWD-5: the reward that reaches the cap is cut to what is left, the next is
        /// zero, and its block still gets its fees. Without Fork 7 nothing is cut.
        #[test]
        fn test_rewards_stop_at_the_supply_cap_from_fork7() {
            use crate::consensus::forks::ForkSchedule;
            use crate::mining::MAX_SUPPLY;
            let genesis = genesis_block();
            for (fork7, last_two, issued) in [
                (None, [50 * IDAG, 50 * IDAG], MAX_SUPPLY + 80 * IDAG),
                (Some(4), [50 * IDAG, 0], MAX_SUPPLY),
                (Some(3), [20 * IDAG, 0], MAX_SUPPLY),
                (Some(1), [20 * IDAG, 0], MAX_SUPPLY),
            ] {
                let forks = ForkSchedule::for_chain(1, Some(1), Some(1), fork7).unwrap();
                let (chain, blocks) = capped_branch(&genesis, forks, 120 * IDAG, COINBASE, 4);
                let paid: Vec<u128> = blocks
                    .iter()
                    .map(|b| {
                        let undo = chain.get_block_undo(&b.hash).unwrap();
                        let entry = undo.balances.iter().find(|e| e.0 == COINBASE);
                        entry.map_or(0, |(_, old, new)| new - old.unwrap_or(0))
                    })
                    .collect();
                let [third, fourth] = last_two;
                let fee = paid[3] - fourth;
                assert_eq!(paid[..3], [50 * IDAG, 50 * IDAG, third], "{fork7:?}");
                assert!(fee > 0 && fee < IDAG, "{fork7:?}");
                assert_eq!(chain.coins_issued(), issued, "{fork7:?}");
                assert_eq!(chain.get_balance(RECEIVER), 100);
            }
        }

        /// RWD-5 over a branch switch: each branch reaches the cap by itself, the
        /// better one gets the coins, and the blocks it merges earn only fees. Every
        /// arrival order, and a chain reopened in between, ends in the same state.
        #[test]
        fn test_supply_cap_holds_over_a_branch_switch_and_a_restart() {
            use crate::consensus::forks::ForkSchedule;
            use crate::mining::MAX_SUPPLY;
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(1, Some(1), Some(1), Some(1)).unwrap();
            let room = 120 * IDAG;
            let (_, a) = capped_branch(&genesis, forks, room, SIDE_MINER, 4);
            let (b_chain, b) = capped_branch(&genesis, forks, room, RIGHT_MINER, 5);
            // c is on b5 and merges a1 to a4. b5's transfer applied, so a4's doesn't.
            let c = ruled_block(
                forks,
                vec![b[4].hash, a[3].hash],
                6,
                digest_after(&b_chain, &b[4]),
                COINBASE,
                vec![],
            );

            let check = |chain: &Blockchain| {
                assert_eq!(chain.applied.last(), Some(c.hash));
                assert_eq!(chain.applied_blocks().len(), 11);
                assert!(a.iter().all(|block| chain.is_blue_block(&block.hash)));
                assert_eq!(chain.coins_issued(), MAX_SUPPLY);
                let b_paid = chain.get_balance(RIGHT_MINER);
                assert!(b_paid > room && b_paid < room + IDAG);
                assert_eq!(chain.get_balance(SIDE_MINER), 0);
                assert_eq!(chain.get_balance(COINBASE), 0);
                digest_after(chain, &c)
            };
            let mut digests = Vec::new();
            for order in [[&a[..], &b[..]], [&b[..], &a[..]]] {
                let mut chain = capped_chain(None, &genesis, forks, room);
                for block in order.concat().iter().chain([&c]) {
                    add_checked(&mut chain, block.clone()).unwrap();
                }
                digests.push(check(&chain));
            }

            // On disk, reopened on branch a at the cap, and again at the end.
            let dir = tempfile::tempdir().unwrap();
            let mut chain = capped_chain(Some(dir.path()), &genesis, forks, room);
            for block in a.iter().chain(&b[..3]) {
                add_checked(&mut chain, block.clone()).unwrap();
            }
            let a_paid = chain.get_balance(SIDE_MINER);
            assert!(a_paid > room && a_paid < room + IDAG);
            let reopened = |old: Blockchain| {
                drop(old);
                let db = reopen(dir.path());
                let mut chain = Blockchain::with_storage(db.clone()).unwrap();
                chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
                chain.evm_enabled = true;
                chain.set_allow_classical_signatures(true);
                chain.set_forks(forks);
                block_on(chain.resume()).unwrap();
                assert_eq!(chain.coins_issued(), MAX_SUPPLY);
                chain
            };
            let mut chain = reopened(chain);
            for block in b[3..].iter().chain([&c]) {
                add_checked(&mut chain, block.clone()).unwrap();
            }
            digests.push(check(&chain));
            digests.push(check(&reopened(chain)));
            assert!(digests.iter().all(|digest| *digest == digests[0]));
        }

        /// RWD-5 needs the sum of the genesis allocations. A database that doesn't
        /// hold it is refused with a Fork 7 height, unless the genesis block shows
        /// there were none.
        #[test]
        fn test_a_chain_without_its_genesis_supply_is_refused_from_fork7() {
            use crate::consensus::forks::ForkSchedule;
            use crate::types::GenesisConfig;
            let forks = ForkSchedule::for_chain(1, Some(1), Some(1), Some(1)).unwrap();
            let mut genesis = genesis_block();
            // This genesis block does not commit to an empty list.
            let mut chain = test_chain(None, &genesis);
            assert!(chain.check_genesis_supply().is_ok());
            chain.set_forks(forks);
            assert!(chain.check_genesis_supply().is_err());
            let chain = capped_chain(None, &genesis, forks, IDAG);
            assert!(chain.check_genesis_supply().is_ok());

            genesis.header.state_root = GenesisConfig::genesis_commitment(
                crate::types::NETWORK_ERA,
                chain.chain_id(),
                GenesisConfig::allocations_digest(&[]).unwrap(),
            );
            let mut chain = test_chain(None, &built(genesis));
            chain.set_forks(forks);
            assert!(chain.check_genesis_supply().is_ok());
        }

        /// Fork 5: a blue block merged with a wrong state root mints nothing, and
        /// its transactions still apply. Before the fork height it is paid like any
        /// blue block. A block merged with the right root is paid either way, also
        /// when its selected parent is off the merging chain.
        #[test]
        fn test_merged_wrong_state_root_mints_nothing_from_fork5() {
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            for fork5 in [None, Some(1)] {
                let forks = ForkSchedule::for_chain(1, fork5, None, None).unwrap();
                let blocks = off_chain_merge(&genesis, forks);
                let c = blocks.last().unwrap().hash;
                let mut chain = forked_chain(None, &genesis, forks);
                for block in &blocks {
                    add_checked(&mut chain, block.clone()).unwrap();
                }
                assert_eq!(chain.applied.last(), Some(c));
                assert_eq!(chain.applied_blocks(), chain.with_dag(|dag| dag.order(&c)));
                // Before the fork: the reward and its share of the transfer's fee.
                let wrong_paid = chain.get_balance(WRONG_MINER);
                if fork5.is_some() {
                    assert_eq!(wrong_paid, 0);
                } else {
                    assert!(wrong_paid > reward(2));
                }
                assert_eq!(chain.get_balance(RIGHT_MINER), reward(2));
                assert_eq!(chain.get_balance(SIDE_MINER), reward(1));
                assert_eq!(chain.get_balance(RECEIVER), 100);
            }
        }

        /// Fork 5, a merged block whose selected parent is on the merging chain:
        /// its parent's undo record gives the root, without moving state.
        #[test]
        fn test_merged_wrong_state_root_beside_the_chain_mints_nothing() {
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
            let mut chain = forked_chain(None, &genesis, forks);
            let mut parent = genesis.clone();
            let mut a = Vec::new();
            for number in 1..=3 {
                let root = digest_after(&chain, &parent);
                let block = ruled_block(forks, vec![parent.hash], number, root, COINBASE, vec![]);
                add_checked(&mut chain, block.clone()).unwrap();
                a.push(block.clone());
                parent = block;
            }
            let pay = transfer(&ALICE, RECEIVER, 100, 0);
            let wrong = ruled_block(
                forks,
                vec![a[0].hash],
                2,
                Hash([9u8; 32]),
                WRONG_MINER,
                vec![pay],
            );
            add_checked(&mut chain, wrong.clone()).unwrap();
            let root = digest_after(&chain, &a[0]);
            let right = ruled_block(forks, vec![a[0].hash], 2, root, RIGHT_MINER, vec![]);
            add_checked(&mut chain, right.clone()).unwrap();
            let parents = vec![a[2].hash, wrong.hash, right.hash];
            let c = ruled_block(
                forks,
                parents,
                4,
                digest_after(&chain, &a[2]),
                COINBASE,
                vec![],
            );
            add_checked(&mut chain, c.clone()).unwrap();

            assert_eq!(chain.applied.last(), Some(c.hash));
            assert_eq!(chain.get_balance(WRONG_MINER), 0);
            assert_eq!(chain.get_balance(RIGHT_MINER), reward(2));
            assert_eq!(chain.get_balance(RECEIVER), 100);
            assert!(chain.merged_parent_digests.is_empty());
        }

        /// Fork 5: the blocks of `off_chain_merge` given in two orders end in the
        /// same state. In the second, the side branch is applied first and the block
        /// with the wrong root is caught on arrival.
        #[test]
        fn test_merged_wrong_state_root_is_handled_alike_in_any_arrival_order() {
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
            let blocks = off_chain_merge(&genesis, forks);
            let c = blocks.last().unwrap();
            let run = |order: [usize; 7]| {
                let mut chain = forked_chain(None, &genesis, forks);
                for i in order {
                    add_checked(&mut chain, blocks[i].clone()).unwrap();
                }
                assert_eq!(chain.applied.last(), Some(c.hash));
                (
                    digest_after(&chain, c),
                    [WRONG_MINER, RIGHT_MINER, SIDE_MINER, RECEIVER].map(|a| chain.get_balance(a)),
                )
            };
            let early = run([0, 1, 2, 3, 4, 5, 6]);
            assert_eq!(early.1, [0, reward(2), reward(1), 100]);
            assert_eq!(run([3, 4, 5, 0, 1, 2, 6]), early);
        }

        /// Fork 5 verdicts are not stored. After a restart, a branch switch that
        /// merges the same blocks again under another chain block finds the same.
        #[test]
        fn test_merged_wrong_state_root_is_found_again_after_a_restart() {
            use crate::consensus::forks::ForkSchedule;
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
            let blocks = off_chain_merge(&genesis, forks);
            let (a3, c) = (&blocks[2], &blocks[6]);

            // c2 merges what c merges, and d2 on it makes that branch the best.
            let other = Address([0x54; 20]);
            let parents = c.header.parent_hashes.clone();
            let c2 = ruled_block(forks, parents, 4, c.header.state_root, other, vec![]);
            let d2_root = {
                let mut chain = forked_chain(None, &genesis, forks);
                for block in blocks[..6].iter().chain([&c2]) {
                    add_checked(&mut chain, block.clone()).unwrap();
                }
                digest_after(&chain, &c2)
            };
            let d2 = ruled_block(forks, vec![c2.hash], 5, d2_root, other, vec![]);

            {
                let mut chain = forked_chain(Some(dir.path()), &genesis, forks);
                for block in &blocks {
                    add_checked(&mut chain, block.clone()).unwrap();
                }
                // Both blocks off c's chain have s1 as their parent: one move.
                assert_eq!(chain.merged_parent_digests.len(), 1);
            }
            let db = reopen(dir.path());
            let mut chain = Blockchain::with_storage(db.clone()).unwrap();
            chain.evm_executor = Some(EvmTransactionExecutor::with_database(db));
            chain.evm_enabled = true;
            chain.set_allow_classical_signatures(true);
            chain.set_forks(forks);
            block_on(chain.resume()).unwrap();
            assert_eq!(chain.applied.last(), Some(c.hash));
            assert!(chain.merged_parent_digests.is_empty());

            add_checked(&mut chain, c2.clone()).unwrap();
            add_checked(&mut chain, d2.clone()).unwrap();
            assert_eq!(chain.applied.last(), Some(d2.hash));
            assert_eq!(
                chain.applied_blocks(),
                chain.with_dag(|dag| dag.order(&d2.hash))
            );
            assert!(chain.applied.contains(&a3.hash) && !chain.applied.contains(&c.hash));
            assert_eq!(chain.get_balance(WRONG_MINER), 0);
            assert_eq!(chain.get_balance(RIGHT_MINER), reward(2));
            assert_eq!(chain.get_balance(RECEIVER), 100);
            assert_eq!(chain.get_balance(COINBASE), 3 * reward(1));
            assert_eq!(chain.get_balance(other), reward(4) + reward(5));
        }

        /// Fork 5: one chain block merges blocks on two different parents off its
        /// chain. State moves to one parent's order, straight on to the other's and
        /// back, and each block is judged against its own parent.
        #[test]
        fn test_merged_blocks_on_two_off_chain_parents() {
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
            let mut chain = forked_chain(None, &genesis, forks);
            let root = digest_after(&chain, &genesis);
            let mut parent = genesis.clone();
            let mut a = Vec::new();
            for number in 1..=3 {
                let root = digest_after(&chain, &parent);
                let block = ruled_block(forks, vec![parent.hash], number, root, COINBASE, vec![]);
                add_checked(&mut chain, block.clone()).unwrap();
                a.push(block.clone());
                parent = block;
            }
            let s1 = ruled_block(forks, vec![genesis.hash], 1, root, SIDE_MINER, vec![]);
            let t1 = ruled_block(
                forks,
                vec![genesis.hash],
                1,
                root,
                Address([0x55; 20]),
                vec![],
            );
            let pay = transfer(&ALICE, RECEIVER, 100, 0);
            let wrong = ruled_block(
                forks,
                vec![s1.hash],
                2,
                Hash([9u8; 32]),
                WRONG_MINER,
                vec![pay],
            );
            let right_root = {
                let mut side = forked_chain(None, &genesis, forks);
                add_checked(&mut side, t1.clone()).unwrap();
                digest_after(&side, &t1)
            };
            let right = ruled_block(forks, vec![t1.hash], 2, right_root, RIGHT_MINER, vec![]);
            for block in [&s1, &t1, &wrong, &right] {
                add_checked(&mut chain, block.clone()).unwrap();
            }
            assert_eq!(chain.applied.last(), Some(a[2].hash));
            let parents = vec![a[2].hash, wrong.hash, right.hash];
            let c = ruled_block(
                forks,
                parents,
                4,
                digest_after(&chain, &a[2]),
                COINBASE,
                vec![],
            );
            add_checked(&mut chain, c.clone()).unwrap();

            assert_eq!(chain.applied.last(), Some(c.hash));
            assert_eq!(
                chain.applied_blocks(),
                chain.with_dag(|dag| dag.order(&c.hash))
            );
            assert_eq!(chain.merged_parent_digests.len(), 2);
            assert_eq!(chain.get_balance(WRONG_MINER), 0);
            assert_eq!(chain.get_balance(RIGHT_MINER), reward(2));
            assert_eq!(chain.get_balance(RECEIVER), 100);
        }

        /// Fork 5: whether a merged block's parent is too far from the chain is
        /// found against the applied order each time, even when that parent's
        /// digest is already known. A block judged right under a short chain is
        /// wrong once the chain has grown past `MAX_MERGED_ROOT_UNDO` above the
        /// parent's branch, and the check leaves the applied order as it found it.
        /// The chain stays well inside `MAX_REORG_UNDO`, so the lower cap is the one
        /// that decides.
        #[test]
        fn test_too_deep_is_found_against_the_applied_order() {
            use crate::blockchain::{MAX_MERGED_ROOT_UNDO, MAX_REORG_UNDO};
            use crate::consensus::forks::ForkSchedule;
            let genesis = genesis_block();
            let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
            let mut chain = forked_chain(None, &genesis, forks);
            let root = digest_after(&chain, &genesis);
            let s1 = ruled_block(forks, vec![genesis.hash], 1, root, SIDE_MINER, vec![]);
            let b_root = {
                let mut side = forked_chain(None, &genesis, forks);
                add_checked(&mut side, s1.clone()).unwrap();
                digest_after(&side, &s1)
            };
            let b = ruled_block(forks, vec![s1.hash], 2, b_root, RIGHT_MINER, vec![]);

            let mut parent = genesis.clone();
            let mut grow = |chain: &mut Blockchain, numbers: std::ops::RangeInclusive<u64>| {
                for number in numbers {
                    let root = digest_after(chain, &parent);
                    let block =
                        ruled_block(forks, vec![parent.hash], number, root, COINBASE, vec![]);
                    add_checked(chain, block.clone()).unwrap();
                    parent = block;
                }
            };
            grow(&mut chain, 1..=3);
            add_checked(&mut chain, s1.clone()).unwrap();
            add_checked(&mut chain, b.clone()).unwrap();
            let before = chain.applied_blocks().to_vec();
            assert!(block_on(chain.wrong_merged_roots(&[&b]))
                .unwrap()
                .is_empty());
            assert_eq!(chain.merged_parent_digests.len(), 1);
            assert_eq!(chain.applied_blocks(), before);

            grow(&mut chain, 4..=MAX_MERGED_ROOT_UNDO as u64 + 1);
            assert!(chain.applied_blocks().len() < MAX_REORG_UNDO);
            let before = chain.applied_blocks().to_vec();
            let wrong = block_on(chain.wrong_merged_roots(&[&b])).unwrap();
            assert_eq!(wrong, std::collections::HashSet::from([b.hash]));
            assert_eq!(chain.applied_blocks(), before);
        }

        /// The network splits in two, each side mines `heavy` and `light` blocks of its
        /// own under Fork 5, and it rejoins with a block merging both tips. Returns a
        /// node from each side, the light side's blocks and the merging block.
        fn split_and_rejoin(heavy: u64, light: u64) -> ([Blockchain; 2], Vec<Block>, Block) {
            let genesis = genesis_block();
            let forks =
                crate::consensus::forks::ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
            let mine = |count: u64, coinbase: Address| {
                let mut node = forked_chain(None, &genesis, forks);
                let mut blocks = vec![genesis.clone()];
                for number in 1..=count {
                    let parent = &blocks[number as usize - 1];
                    let root = digest_after(&node, parent);
                    let block =
                        ruled_block(forks, vec![parent.hash], number, root, coinbase, vec![]);
                    add_checked(&mut node, block.clone()).unwrap();
                    blocks.push(block);
                }
                blocks.remove(0);
                (node, blocks)
            };
            let (mut heavy_node, heavy_blocks) = mine(heavy, COINBASE);
            let (mut light_node, light_blocks) = mine(light, SIDE_MINER);

            for block in &light_blocks {
                add_checked(&mut heavy_node, block.clone()).unwrap();
            }
            for block in &heavy_blocks {
                add_checked(&mut light_node, block.clone()).unwrap();
            }
            let tip = heavy_blocks.last().unwrap();
            let merge = ruled_block(
                forks,
                vec![tip.hash, light_blocks.last().unwrap().hash],
                heavy + 1,
                digest_after(&heavy_node, tip),
                COINBASE,
                vec![],
            );
            add_checked(&mut heavy_node, merge.clone()).unwrap();
            add_checked(&mut light_node, merge.clone()).unwrap();
            ([heavy_node, light_node], light_blocks, merge)
        }

        /// Fork 5: after a network split both sides end on the same chain, and
        /// `MAX_MERGED_ROOT_UNDO` takes no reward from the side that lost. A block of
        /// that side has every block the other side mined in its anticone, so it is
        /// red once those are more than k, long before its parent is too far from the
        /// chain for the check of its state root. With k or fewer it is paid. The two
        /// sides exchange nothing while split; a link that is only slow is not covered.
        #[test]
        fn test_a_network_split_costs_no_reward_through_the_merged_root_limit() {
            use crate::blockchain::MAX_MERGED_ROOT_UNDO;
            use crate::consensus::kcluster::KCLUSTER_K;
            let k = KCLUSTER_K as u64;
            let over_the_limit = MAX_MERGED_ROOT_UNDO as u64 + 10;
            for (heavy, light) in [(k, k - 1), (k + 1, k), (over_the_limit, over_the_limit - 5)] {
                let ([a, mut b], light_blocks, merge) = split_and_rejoin(heavy, light);

                assert_eq!(a.applied.last(), Some(merge.hash));
                assert_eq!(a.applied, b.applied);
                assert_eq!(digest_after(&a, &merge), digest_after(&b, &merge));

                let red = a.with_dag(|dag| dag.reds(&merge.hash));
                let paid: u128 = light_blocks
                    .iter()
                    .filter(|block| !red.contains(&block.hash))
                    .map(|block| reward(block.header.block_number))
                    .sum();
                assert_eq!(a.get_balance(SIDE_MINER), paid);
                assert_eq!(paid > 0, heavy <= k, "{heavy} against {light} blocks");

                if heavy == over_the_limit {
                    // The limit does call the later ones wrong, but they are red.
                    let light: Vec<&Block> = light_blocks.iter().collect();
                    let wrong = block_on(b.wrong_merged_roots(&light)).unwrap();
                    assert!(!wrong.is_empty() && wrong.is_subset(&red));
                }
            }
        }

        /// A call that runs out of gas is the sender's own fault: failed receipt, fee
        /// paid, nonce advanced, block accepted.
        #[test]
        fn test_evm_out_of_gas_is_a_failed_receipt() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let counter = chain
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 0);

            let deploy = evm_transaction(&ALICE, Address::zero(), 0, 0, creation_code(&COUNTER));
            let block1 = block_on_top(genesis.hash, 1, vec![deploy]);
            block_on(chain.add_block_unchecked(block1.clone())).unwrap();
            let balance_before = chain.get_balance(alice);

            // Enough gas to start the call, not enough to read and write the slot.
            let call = Transaction::with_data(alice, counter, 0, FEE, 1, vec![0u8; 4], 21_500)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(&ALICE);
            let block2 = block_on_top(block1.hash, 2, vec![call.clone()]);
            block_on(chain.add_block_unchecked(block2)).unwrap();

            let receipt = chain.get_tx_receipt(&call.hash).unwrap();
            assert!(!receipt.success);
            assert_eq!(receipt.gas_used, 21_500);
            // All its gas was used: charged the fee, less the rounding of fee per gas.
            assert_eq!(
                chain.get_balance(alice),
                balance_before - FEE / 21_500 * 21_500
            );
            assert_eq!(chain.get_nonce(alice), 2);
            assert_eq!(slot_0(&chain, counter), None);
        }

        /// Creation code that deploys `runtime` of any length: CODECOPY the runtime,
        /// which follows these 11 bytes, to memory 0 and RETURN it.
        fn deploy_code(runtime: &[u8]) -> Vec<u8> {
            let n = runtime.len() as u8;
            let mut code = vec![0x60, n, 0x80, 0x60, 11, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
            code.extend_from_slice(runtime);
            code
        }

        /// Runtime code: store the block context in slots 0 to 8. BASEFEE, COINBASE,
        /// PREVRANDAO, BLOCKHASH of 1, 3, 0 and 4, NUMBER, TIMESTAMP; then STOP.
        const BLOCK_CONTEXT: [u8; 45] = [
            0x48, 0x60, 0x00, 0x55, // BASEFEE -> 0
            0x41, 0x60, 0x01, 0x55, // COINBASE -> 1
            0x44, 0x60, 0x02, 0x55, // PREVRANDAO -> 2
            0x60, 0x01, 0x40, 0x60, 0x03, 0x55, // BLOCKHASH(1) -> 3
            0x60, 0x03, 0x40, 0x60, 0x04, 0x55, // BLOCKHASH(3) -> 4
            0x60, 0x00, 0x40, 0x60, 0x05, 0x55, // BLOCKHASH(0) -> 5
            0x60, 0x04, 0x40, 0x60, 0x06, 0x55, // BLOCKHASH(4) -> 6
            0x43, 0x60, 0x07, 0x55, // NUMBER -> 7
            0x42, 0x60, 0x08, 0x55, // TIMESTAMP -> 8
            0x00, // STOP
        ];

        fn slot(chain: &Blockchain, contract: Address, index: u8) -> [u8; 32] {
            let key: [u8; 32] = word(index).try_into().unwrap();
            let value = chain
                .evm_executor()
                .unwrap()
                .get_contract_storage(contract, &key)
                .unwrap_or_default();
            let mut out = [0u8; 32];
            out[32 - value.len()..].copy_from_slice(&value);
            out
        }

        fn u128_word(value: u128) -> [u8; 32] {
            let mut out = [0u8; 32];
            out[16..].copy_from_slice(&value.to_be_bytes());
            out
        }

        /// Roadmap 1.7: BASEFEE, COINBASE, PREVRANDAO, NUMBER, TIMESTAMP and BLOCKHASH
        /// read the executing block's header and its selected-parent chain. The call
        /// runs in a block numbered 4 whose selected parent is numbered 1 and whose
        /// other parent is numbered 3, so the selected chain has no block numbered 2
        /// or 3: BLOCKHASH(3) is zero. BLOCKHASH of the block's own number is zero.
        #[test]
        fn test_evm_block_context_matches_the_header() {
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let contract = chain
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 0);

            let deploy =
                evm_transaction(&ALICE, Address::zero(), 0, 0, deploy_code(&BLOCK_CONTEXT));
            let heavy = block_with_work(vec![genesis.hash], 1, 1_000, vec![deploy]);
            let a1 = block_with_work(vec![genesis.hash], 1, 1, vec![]);
            let a2 = block_with_work(vec![a1.hash], 2, 1, vec![]);
            let a3 = block_with_work(vec![a2.hash], 3, 1, vec![]);
            // Calldata routes it to the EVM; a transaction without data is a transfer.
            let call = evm_transaction(&ALICE, contract, 0, 1, vec![0u8; 4]);
            let merge = block_with_work(vec![a3.hash, heavy.hash], 4, 10, vec![call.clone()]);
            for block in [&heavy, &a1, &a2, &a3, &merge] {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
            }
            assert_eq!(chain.dag().selected_parent(&merge.hash), Some(heavy.hash));
            assert!(chain.get_tx_receipt(&call.hash).unwrap().success);

            let mut coinbase = [0u8; 32];
            coinbase[12..].copy_from_slice(&COINBASE.0);
            assert_eq!(slot(&chain, contract, 0), u128_word(BASE_FEE));
            assert_eq!(slot(&chain, contract, 1), coinbase);
            assert_eq!(
                slot(&chain, contract, 2),
                crate::evm::prevrandao_for(&heavy.hash)
            );
            assert_eq!(slot(&chain, contract, 3), heavy.hash.0);
            assert_eq!(slot(&chain, contract, 4), [0u8; 32]);
            assert_eq!(slot(&chain, contract, 5), genesis.hash.0);
            assert_eq!(slot(&chain, contract, 6), [0u8; 32]);
            assert_eq!(slot(&chain, contract, 7), u128_word(4));
            assert_eq!(
                slot(&chain, contract, 8),
                u128_word(u128::from(merge.header.timestamp))
            );
        }

        /// Roadmap 1.7: the payer is charged gas used times the effective gas price,
        /// not the whole fee. The base-fee part of each charge is burned and the tip
        /// split 50/50 with the coinbase (D2). A legacy transaction's price is its fee
        /// over its gas limit; an EIP-1559 one pays the base fee plus its priority fee,
        /// capped by its max fee per gas.
        #[test]
        fn test_sender_pays_only_for_gas_used() {
            const TIP: u128 = 10;
            const PRICE: u128 = BASE_FEE + TIP;
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let (alice, bob) = (address_of(&ALICE), address_of(&BOB));
            chain.set_balance(alice, 10 * FEE).unwrap();
            chain.set_balance(bob, 10 * FEE).unwrap();

            let deploy = Transaction::with_data(
                alice,
                Address::zero(),
                0,
                PRICE * 200_000,
                0,
                creation_code(&COUNTER),
                200_000,
            )
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign(&ALICE);
            // A transfer that declares 50,000 gas is charged for 21,000.
            let mut send = Transaction::new(alice, RECEIVER, 100, PRICE * 50_000, 1);
            send.gas_limit = 50_000;
            let send = send
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(&ALICE);
            // Its fee allows 3x the base fee per gas; it pays base fee plus 4.
            let mut eip1559 = Transaction::new(bob, RECEIVER, 50, 3 * BASE_FEE * 21_000, 0);
            eip1559.max_fee_per_gas = Some(2 * BASE_FEE);
            eip1559.max_priority_fee_per_gas = Some(4);
            let eip1559 = eip1559
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(&BOB);

            let block = block_on_top(
                genesis.hash,
                1,
                vec![deploy.clone(), send.clone(), eip1559.clone()],
            );
            block_on(chain.add_block_unchecked(block)).unwrap();

            let deploy_receipt = chain.get_tx_receipt(&deploy.hash).unwrap();
            assert!(deploy_receipt.success);
            let deploy_gas = deploy_receipt.gas_used;
            assert!(deploy_gas > 21_000 && deploy_gas < 200_000);
            assert_eq!(deploy_receipt.effective_gas_price, PRICE);
            let send_receipt = chain.get_tx_receipt(&send.hash).unwrap();
            assert_eq!(
                (send_receipt.gas_used, send_receipt.effective_gas_price),
                (21_000, PRICE)
            );
            let eip1559_receipt = chain.get_tx_receipt(&eip1559.hash).unwrap();
            assert_eq!(
                (
                    eip1559_receipt.gas_used,
                    eip1559_receipt.effective_gas_price
                ),
                (21_000, BASE_FEE + 4)
            );

            let charges = [
                (PRICE * u128::from(deploy_gas), deploy_gas),
                (PRICE * 21_000, 21_000),
                ((BASE_FEE + 4) * 21_000, 21_000),
            ];
            assert_eq!(
                chain.get_balance(alice),
                10 * FEE - charges[0].0 - charges[1].0 - 100
            );
            assert_eq!(chain.get_balance(bob), 10 * FEE - charges[2].0 - 50);
            let (mut share, mut burned) = (0, 0);
            for (charged, gas) in charges {
                let (s, b) = crate::mining::split_transaction_fee(charged, BASE_FEE, gas);
                share += s;
                burned += b;
            }
            assert_eq!(
                share,
                (TIP * u128::from(deploy_gas) + TIP * 21_000 + 4 * 21_000) / 2
            );
            let reward = crate::mining::get_block_reward(1, StreamType::StreamA);
            assert_eq!(chain.get_balance(COINBASE), reward + share);
            assert_eq!(chain.get_total_fees_burned(), burned);
            assert_eq!(share + burned, charges.iter().map(|c| c.0).sum::<u128>());
        }

        /// Roadmap 1.7: eth_getTransactionReceipt reports gasUsed and
        /// effectiveGasPrice as Ethereum does: their product is the fee paid.
        #[test]
        fn test_receipt_reports_effective_gas_price() {
            const PRICE: u128 = BASE_FEE + 10;
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 10 * FEE).unwrap();
            let mut send = Transaction::new(alice, RECEIVER, 100, PRICE * 30_000, 0);
            send.gas_limit = 30_000;
            let send = send
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign(&ALICE);
            let block = block_on_top(genesis.hash, 1, vec![send.clone()]);
            block_on(chain.add_block_unchecked(block)).unwrap();

            let server =
                crate::rpc::RpcServer::without_auth(Arc::new(tokio::sync::RwLock::new(chain)));
            let request = crate::rpc::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                method: "eth_getTransactionReceipt".to_string(),
                params: Some(serde_json::json!([format!("0x{}", hex::encode(send.hash))])),
                id: Some(serde_json::json!(1)),
            };
            let response = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(server.handle_request(request, None, None));
            let receipt = response.result.expect("receipt");
            assert_eq!(receipt["gasUsed"], format!("0x{:x}", 21_000));
            assert_eq!(receipt["effectiveGasPrice"], format!("0x{:x}", PRICE));
        }

        /// eth_getLogs over a real contract. Two parallel blocks share a number and a
        /// transaction: both blocks' logs are found, the shared transaction's once, and
        /// every log is the one its receipt gives.
        #[test]
        fn test_get_logs_covers_parallel_blocks_once() {
            use serde_json::{json, Value};
            // LOG1 with the call data's first word as topic and 32 zero bytes of data,
            // then LOG2 with topics 1 and that word, and no data.
            const LOGGER: [u8; 19] = [
                0x60, 0x00, 0x35, 0x60, 0x20, 0x60, 0x00, 0xa1, 0x60, 0x00, 0x35, 0x60, 0x01, 0x60,
                0x00, 0x60, 0x00, 0xa2, 0x00,
            ];
            let genesis = genesis_block();
            let dir = tempfile::tempdir().unwrap();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let (alice, carol) = (address_of(&ALICE), address_of(&CAROL));
            chain.set_balance(alice, 100 * FEE).unwrap();
            chain.set_balance(carol, 100 * FEE).unwrap();
            let logger = chain
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 0);

            let deploy = evm_transaction(&ALICE, Address::zero(), 0, 0, creation_code(&LOGGER));
            let first = evm_transaction(&ALICE, logger, 0, 1, word(7));
            let second = evm_transaction(&CAROL, logger, 0, 0, word(8));
            let shared = evm_transaction(&ALICE, logger, 0, 2, word(9));
            let other = evm_transaction(&CAROL, logger, 0, 1, word(10));
            let one = block_on_top(genesis.hash, 1, vec![deploy, first.clone(), second.clone()]);
            // The heavier of the two parallel blocks applies first, so the light one
            // skips the shared transaction.
            let mut heavy = block_on_top(one.hash, 2, vec![shared.clone()]);
            heavy.header.difficulty = 64;
            let heavy = built(heavy);
            let light = block_on_top(one.hash, 2, vec![shared.clone(), other.clone()]);
            let merge = block_on_parents(vec![heavy.hash, light.hash], 3, vec![]);
            for block in [&one, &heavy, &light, &merge] {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
            }
            assert_eq!(chain.applied_blocks_at(2), vec![heavy.hash, light.hash]);

            let server =
                crate::rpc::RpcServer::without_auth(Arc::new(tokio::sync::RwLock::new(chain)));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let call = |method: &str, params: Value| {
                let request = crate::rpc::JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    method: method.to_string(),
                    params: Some(params),
                    id: Some(json!(1)),
                };
                runtime.block_on(server.handle_request(request, None, None))
            };
            let logs = |filter: Value| -> Vec<Value> {
                let response = call("eth_getLogs", json!([filter]));
                let found = response.result.expect("logs");
                found.as_array().unwrap().clone()
            };
            // (block, transaction, position in it, position among the block's logs)
            let places = |found: &[Value]| -> Vec<(String, String, String, String)> {
                let text = |log: &Value, key: &str| log[key].as_str().unwrap().to_string();
                found
                    .iter()
                    .map(|log| {
                        (
                            text(log, "blockHash"),
                            text(log, "transactionHash"),
                            text(log, "transactionIndex"),
                            text(log, "logIndex"),
                        )
                    })
                    .collect()
            };
            let place = |block: &Block, tx: &Transaction, tx_index: u8, log_index: u8| {
                (
                    block.hash.to_string(),
                    tx.hash.to_string(),
                    format!("0x{tx_index:x}"),
                    format!("0x{log_index:x}"),
                )
            };

            let all = logs(json!({ "fromBlock": "earliest", "toBlock": "latest" }));
            assert_eq!(
                places(&all),
                vec![
                    place(&one, &first, 1, 0),
                    place(&one, &first, 1, 1),
                    place(&one, &second, 2, 2),
                    place(&one, &second, 2, 3),
                    place(&heavy, &shared, 0, 0),
                    place(&heavy, &shared, 0, 1),
                    place(&light, &other, 1, 0),
                    place(&light, &other, 1, 1),
                ]
            );
            let hex_word = |value: u8| format!("0x{}", hex::encode(word(value)));
            assert_eq!(
                all[0]["address"],
                json!(format!("0x{}", hex::encode(logger)))
            );
            assert_eq!(all[0]["blockNumber"], json!("0x1"));
            assert_eq!(all[0]["topics"], json!([hex_word(7)]));
            assert_eq!(all[0]["data"], json!(hex_word(0)));
            assert_eq!(all[1]["topics"], json!([hex_word(1), hex_word(7)]));
            assert_eq!(all[1]["data"], json!("0x"));
            // The receipts give the same objects.
            let mut in_receipts = Vec::new();
            for tx in [&first, &second, &shared, &other] {
                let receipt = call("eth_getTransactionReceipt", json!([tx.hash.to_string()]));
                in_receipts.extend(receipt.result.unwrap()["logs"].as_array().unwrap().clone());
            }
            assert_eq!(in_receipts, all);

            // Ranges, and one block by its hash.
            assert_eq!(
                logs(json!({ "fromBlock": "0x2", "toBlock": "0x2" })),
                all[4..]
            );
            assert_eq!(
                logs(json!({ "fromBlock": "0x0", "toBlock": "0x1" })),
                all[..4]
            );
            assert_eq!(
                logs(json!({ "blockHash": light.hash.to_string() })),
                all[6..]
            );
            assert!(logs(json!({})).is_empty()); // the latest block only
            assert!(logs(json!({ "fromBlock": "0x4", "toBlock": "0x9" })).is_empty());

            // Address and topic filters.
            let every = |mut filter: Value| {
                filter["fromBlock"] = json!("0x0");
                logs(filter)
            };
            let contract = format!("0x{}", hex::encode(logger));
            let stranger = format!("0x{}", hex::encode(RECEIVER));
            assert_eq!(every(json!({ "address": contract })), all);
            assert_eq!(every(json!({ "address": [stranger, contract] })), all);
            assert_eq!(every(json!({ "address": [], "topics": [] })), all);
            assert!(every(json!({ "address": stranger })).is_empty());
            assert_eq!(every(json!({ "topics": [hex_word(7)] })), all[..1]);
            assert_eq!(
                every(json!({ "topics": [[hex_word(7), hex_word(8)]] })),
                vec![all[0].clone(), all[2].clone()]
            );
            // A position with no value matches any topic there, but there must be one.
            assert_eq!(every(json!({ "topics": [null, hex_word(9)] })), all[5..6]);
            assert_eq!(every(json!({ "topics": [[], null] })).len(), 4);

            for bad in [
                json!([]),
                json!([{ "fromBlock": "0x2", "toBlock": "0x1" }]),
                json!([{ "fromBlock": 1 }]),
                json!([{ "blockHash": one.hash.to_string(), "fromBlock": "0x0" }]),
                json!([{ "topics": hex_word(7) }]),
                json!([{ "topics": [null, null, null, null, null] }]),
                json!([{ "topics": ["0x07"] }]),
                json!([{ "address": [7] }]),
            ] {
                let error = call("eth_getLogs", bad.clone()).error.expect("an error");
                assert_eq!(error.code, crate::rpc::RPC_INVALID_PARAMS, "{bad}");
            }
            // The chain is too short to have a final block, and no block has this hash.
            for missing in [
                json!([{ "fromBlock": "0x0", "toBlock": "finalized" }]),
                json!([{ "blockHash": first.hash.to_string() }]),
            ] {
                let error = call("eth_getLogs", missing).error.expect("an error");
                assert_eq!(error.code, crate::rpc::RPC_BLOCK_NOT_FOUND);
            }
        }

        /// Native transfers and EVM calls in one block see each other's writes:
        /// balance, nonce, contract code and storage.
        #[test]
        fn test_native_and_evm_share_block_state() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let (alice, carol) = (address_of(&ALICE), address_of(&CAROL));
            chain.set_balance(alice, 100 * FEE).unwrap();
            let counter = chain
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 0);

            let txs = vec![
                // The EVM deploys the counter and advances Alice's nonce.
                evm_transaction(&ALICE, Address::zero(), 0, 0, creation_code(&COUNTER)),
                // Native: needs the nonce the EVM wrote. Funds Carol, who had nothing.
                transfer(&ALICE, carol, 10 * FEE, 1),
                // EVM: needs the code from tx 0 and, to send 7 along, Carol's balance
                // from tx 1.
                evm_transaction(&CAROL, counter, 7, 0, vec![0u8; 4]),
                // EVM: reads the slot tx 2 wrote.
                evm_transaction(&ALICE, counter, 0, 2, vec![0u8; 4]),
                // Native: needs the nonce and balance the EVM wrote for Carol in tx 2.
                transfer(&CAROL, RECEIVER, 5, 1),
            ];
            let block = block_on_top(genesis.hash, 1, txs.clone());
            block_on(chain.add_block_unchecked(block)).unwrap();

            for tx in &txs {
                assert!(chain.get_tx_receipt(&tx.hash).unwrap().success);
            }
            assert_eq!(slot_0(&chain, counter), Some(word(2)));
            assert_eq!(chain.get_balance(counter), 7);
            let (carol_paid, _, _) = paid(&chain, &[&txs[2], &txs[4]]);
            assert_eq!(chain.get_balance(carol), 10 * FEE - 7 - 5 - carol_paid);
            assert_eq!(chain.get_nonce(carol), 2);
            assert_eq!(chain.get_balance(RECEIVER), 5);
            assert_eq!(chain.get_nonce(alice), 3);
            let (alice_paid, _, _) = paid(&chain, &[&txs[0], &txs[1], &txs[3]]);
            assert_eq!(chain.get_balance(alice), 100 * FEE - 10 * FEE - alice_paid);
        }

        /// Undoing a block from its record restores the state from before it and
        /// removes its receipts. The block can then be applied again.
        #[test]
        fn test_undo_block_restores_state() {
            let dir = tempfile::tempdir().unwrap();
            let genesis = genesis_block();
            let mut chain = test_chain(Some(dir.path()), &genesis);
            let alice = address_of(&ALICE);
            chain.set_balance(alice, 100 * FEE).unwrap();
            let counter = chain
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 1);
            let watched = [alice, RECEIVER, COINBASE, counter];
            let before = snapshot(&chain, &watched);

            let txs = vec![
                transfer(&ALICE, RECEIVER, 100, 0),
                evm_transaction(&ALICE, Address::zero(), 0, 1, creation_code(&COUNTER)),
                evm_transaction(&ALICE, counter, 3, 2, vec![0u8; 4]),
            ];
            let block = block_on_top(genesis.hash, 1, txs.clone());
            block_on(chain.add_block_unchecked(block.clone())).unwrap();
            let after = snapshot(&chain, &watched);
            assert_ne!(after, before);
            assert_eq!(slot_0(&chain, counter), Some(word(1)));

            // The record holds the old and the new value of every key the block wrote.
            let undo = chain.get_block_undo(&block.hash).unwrap();
            assert!(undo.balances.contains(&(RECEIVER, None, 100)));
            assert!(undo
                .balances
                .iter()
                .any(|(a, old, _)| *a == alice && *old == Some(100 * FEE)));
            assert!(undo.nonces.contains(&(alice, None, 3)));
            assert_eq!(undo.code, vec![(counter, None, COUNTER.to_vec())]);
            assert_eq!(undo.storage.len(), 1);
            assert_eq!(undo.tx_hashes.len(), 3);

            block_on(chain.undo_block(&block.hash)).unwrap();
            assert_eq!(snapshot(&chain, &watched), before);
            for tx in &txs {
                assert!(chain.get_tx_receipt(&tx.hash).is_none());
            }
            let executor = chain.evm_executor().unwrap();
            assert_eq!(executor.get_contract_code(counter), None);
            assert_eq!(slot_0(&chain, counter), None);
            // The record is used up; the block itself is still stored.
            assert!(chain.get_block_undo(&block.hash).is_none());
            assert!(block_on(chain.undo_block(&block.hash)).is_err());
            assert!(chain.has_block_hash(&block.hash));

            // Apply the block's state again.
            let reward = crate::mining::get_block_reward(1, StreamType::StreamA);
            let overlay = block_on(chain.execute_block(&block, Some(reward))).unwrap();
            block_on(chain.commit_block_state(&block, overlay)).unwrap();
            assert_eq!(snapshot(&chain, &watched), after);
            assert_eq!(slot_0(&chain, counter), Some(word(1)));
            for tx in &txs {
                assert!(chain.get_tx_receipt(&tx.hash).unwrap().success);
            }

            // Blocks are undone newest first: once a later block has written over
            // this block's values, undoing it is refused and changes nothing.
            let later = block_on_top(block.hash, 2, vec![transfer(&ALICE, RECEIVER, 1, 3)]);
            block_on(chain.add_block_unchecked(later.clone())).unwrap();
            let with_later = snapshot(&chain, &watched);
            assert!(block_on(chain.undo_block(&block.hash)).is_err());
            assert_eq!(snapshot(&chain, &watched), with_later);
            block_on(chain.undo_block(&later.hash)).unwrap();
            block_on(chain.undo_block(&block.hash)).unwrap();
            assert_eq!(snapshot(&chain, &watched), before);
        }

        /// The node that mined a block (local path) and a peer that received it (sync
        /// path) end with the same state.
        #[test]
        fn test_local_and_sync_paths_agree() {
            let (miner_dir, peer_dir) =
                (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let genesis = genesis_block();
            let mut miner_node = test_chain(Some(miner_dir.path()), &genesis);
            let mut peer_node = test_chain(Some(peer_dir.path()), &genesis);
            let alice = address_of(&ALICE);
            let counter = miner_node
                .evm_executor()
                .unwrap()
                .generate_contract_address(alice, 1);

            for chain in [&mut miner_node, &mut peer_node] {
                chain.set_balance(alice, 100 * FEE).unwrap();
            }

            let txs = vec![
                transfer(&ALICE, RECEIVER, 100, 0),
                evm_transaction(&ALICE, Address::zero(), 0, 1, creation_code(&COUNTER)),
                evm_transaction(&ALICE, counter, 0, 2, vec![0u8; 4]),
            ];
            let block = seal(&miner_node, block_on_top(genesis.hash, 1, txs.clone()));
            block_on(miner_node.add_block_unchecked(block.clone())).unwrap();
            assert!(block_on(peer_node.add_block_for_sync(block.clone())).unwrap());

            let watched = [alice, RECEIVER, COINBASE, counter];
            assert_eq!(
                snapshot(&miner_node, &watched),
                snapshot(&peer_node, &watched)
            );
            let reward = crate::mining::get_block_reward(1, StreamType::StreamA);
            for chain in [&miner_node, &peer_node] {
                let (charged, share, burned) = paid(chain, &txs.iter().collect::<Vec<_>>());
                assert_eq!(chain.get_balance(alice), 100 * FEE - 100 - charged);
                assert_eq!(chain.get_balance(RECEIVER), 100);
                assert_eq!(chain.get_balance(COINBASE), reward + share);
                assert_eq!(chain.get_total_fees_burned(), burned);
                assert_eq!(slot_0(chain, counter), Some(word(1)));
                assert_eq!(
                    chain.get_block_undo(&block.hash),
                    miner_node.get_block_undo(&block.hash)
                );
            }
        }

        /// The depth the slim tests use in place of `SLIM_DEPTH`.
        const TEST_SLIM_DEPTH: u64 = 3;

        /// `block` with a header signature of the ML-DSA-87 sizes. These tests add
        /// blocks unchecked, so it need not verify, and the block hash leaves it out.
        fn with_header_signature(mut block: Block) -> Block {
            let kind = crate::pqc::PqAccountType::MlDsa87;
            block.header.pq_signature = Some(crate::pqc::PqSignature::new(
                kind,
                vec![block.header.block_number as u8; kind.signature_size()],
                vec![0xA5; kind.public_key_size()],
            ));
            block
        }

        /// Genesis, then blocks 1 to 8 in a line, each with a header signature.
        /// Block 2 carries a transfer signed by `account`.
        fn slim_test_blocks(account: &crate::pqc::PqAccount) -> Vec<Block> {
            let mut blocks = vec![genesis_block()];
            for number in 1..=8u64 {
                let txs = if number == 2 {
                    let tx = Transaction::new(account.address(), RECEIVER, 100, FEE, 0)
                        .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                        .sign_pq(account)
                        .expect("ML-DSA signing");
                    vec![tx]
                } else {
                    vec![]
                };
                let parent = blocks.last().unwrap().hash;
                let block = block_with_work(vec![parent], number, 1, txs);
                blocks.push(with_header_signature(block));
            }
            blocks
        }

        /// A chain on `db` that slims by `TEST_SLIM_DEPTH` alone.
        fn slim_test_open(db: Arc<Database>) -> Blockchain {
            Blockchain::with_storage_and_slim_limits(db, TEST_SLIM_DEPTH, usize::MAX).unwrap()
        }

        /// A chain on disk in `dir` that slims blocks `TEST_SLIM_DEPTH` below its
        /// highest, with `blocks` added and `funded` able to pay.
        fn slim_test_chain(dir: &std::path::Path, blocks: &[Block], funded: Address) -> Blockchain {
            let db = Arc::new(Database::open(dir.join("db")).unwrap());
            let mut chain = slim_test_open(db);
            chain.set_balance(funded, 10 * FEE).unwrap();
            for block in blocks {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
            }
            chain
        }

        fn block_bytes(block: &Block) -> Vec<u8> {
            bincode::serialize(block).unwrap()
        }

        /// For each of `blocks`, whether the chain's in-memory copy is slim. Also
        /// checks that the chain's own record of it agrees.
        fn slim_in_memory(chain: &Blockchain, blocks: &[Block]) -> Vec<bool> {
            let data = chain.blocks_read();
            for (held, &slim) in data.blocks.iter().zip(&data.slim) {
                assert_eq!(held.is_slim(), slim, "block {}", held.header.block_number);
            }
            assert_eq!(data.slim.len(), data.blocks.len());
            blocks
                .iter()
                .map(|block| data.blocks[data.block_by_hash[&block.hash]].is_slim())
                .collect()
        }

        /// Every reader that returns blocks gives the blocks of the line `blocks`
        /// (genesis first) byte for byte as they were added, slim in memory or not.
        fn assert_served_in_full(chain: &Blockchain, blocks: &[Block]) {
            let want: Vec<Vec<u8>> = blocks.iter().map(block_bytes).collect();
            let same = |got: Vec<Block>, want: &[Vec<u8>]| {
                got.iter().map(block_bytes).collect::<Vec<_>>() == want
            };
            for (block, want) in blocks.iter().zip(&want) {
                let number = block.header.block_number;
                let by_hash = chain.get_block_by_hash(&block.hash).unwrap();
                assert!(block_bytes(&by_hash) == *want, "by hash, block {number}");
                let by_number = chain.get_block_by_number(number).unwrap();
                assert!(
                    block_bytes(&by_number) == *want,
                    "by number, block {number}"
                );
            }
            assert!(same(chain.get_blocks(), &want), "get_blocks");
            assert!(
                same(chain.get_blocks_tail(5), &want[want.len() - 5..]),
                "get_blocks_tail"
            );
            assert!(
                same(
                    chain.blocks_after(&[blocks[0].hash], 0, 100, usize::MAX),
                    &want[1..]
                ),
                "blocks_after"
            );
            assert!(
                same(
                    chain.blocks_after(&[blocks[0].hash], 1, 3, usize::MAX),
                    &want[2..5]
                ),
                "blocks_after, a page"
            );
            let two_blocks = want[1].len() + want[2].len();
            assert!(
                same(
                    chain.blocks_after(&[blocks[0].hash], 0, 100, two_blocks),
                    &want[1..3]
                ),
                "blocks_after, up to a size"
            );
            let mut by_stream = chain.latest_stream_blocks(StreamType::StreamA, 100);
            by_stream.reverse();
            assert!(same(by_stream, &want), "latest_stream_blocks");
            let latest = chain.get_latest_block().unwrap();
            assert!(block_bytes(&latest) == want[want.len() - 1], "latest");

            let tx = &blocks[2].transactions[0];
            let (block, found, index) = chain.get_transaction_by_hash(&tx.hash).unwrap();
            assert!(block_bytes(&block) == want[2], "block of the transaction");
            assert_eq!(index, 0);
            assert_eq!(
                bincode::serialize(&found).unwrap(),
                bincode::serialize(tx).unwrap()
            );
            assert!(found.pq_signature.as_ref().unwrap().verify_size());
        }

        /// What a restart must leave unchanged.
        #[derive(Debug, PartialEq)]
        struct ChainSummary {
            applied: Vec<Hash>,
            latest: Option<Hash>,
            highest: u64,
            block_count: usize,
            streams: [u64; 3],
            genesis: Option<Hash>,
            sync_tip: Option<(Hash, u128)>,
            dag_blocks: usize,
            best_tip: Option<Hash>,
            transactions: usize,
            received: u128,
        }

        fn chain_summary(chain: &Blockchain) -> ChainSummary {
            ChainSummary {
                applied: chain.applied_blocks().to_vec(),
                latest: chain.get_latest_block().map(|block| block.hash),
                highest: chain.latest_block_number(),
                block_count: chain.get_block_count(),
                streams: chain.stream_block_counts(),
                genesis: chain.genesis_hash(),
                sync_tip: chain.sync_tip(),
                dag_blocks: chain.dag().len(),
                best_tip: chain.dag().best_tip(),
                transactions: chain.transaction_count(),
                received: chain.get_balance(RECEIVER),
            }
        }

        /// A chain with a database keeps blocks `slim_depth` below its highest
        /// without their signature bytes, and every reader still returns them in
        /// full, from the block store.
        #[test]
        fn test_old_blocks_are_slim_in_memory_and_served_in_full() {
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let blocks = slim_test_blocks(&account);
            let mut chain = slim_test_chain(dir.path(), &blocks, account.address());
            assert_eq!(chain.get_balance(RECEIVER), 100);

            // Blocks 1 to 5 are three or more below block 8. Genesis is too, but
            // has no signature to drop.
            assert_eq!(
                slim_in_memory(&chain, &blocks),
                [false, true, true, true, true, true, false, false, false]
            );
            assert_served_in_full(&chain, &blocks);
            // The slice `with_blocks` lends is the in-memory copies.
            assert_eq!(
                chain.with_blocks(|held| held.iter().filter(|b| b.is_slim()).count()),
                5
            );

            // A block that arrives late on an old parent is slimmed at once.
            let late = with_header_signature(block_with_work(vec![blocks[0].hash], 1, 2, vec![]));
            block_on(chain.add_block_unchecked(late.clone())).unwrap();
            assert_eq!(slim_in_memory(&chain, std::slice::from_ref(&late)), [true]);
            let served = chain.get_block_by_hash(&late.hash).unwrap();
            assert_eq!(block_bytes(&served), block_bytes(&late));

            // If the store loses a slim block, readers report it missing. They
            // never hand out the slim copy.
            let db = chain.database().unwrap();
            assert!(BlockStore::new(&db).delete_block(&blocks[3].hash).unwrap());
            assert!(chain.has_block_hash(&blocks[3].hash));
            assert!(chain.get_block_by_hash(&blocks[3].hash).is_none());
            assert!(chain.get_block_by_number(3).is_none());
            let served = chain.blocks_after(&[blocks[0].hash], 0, 100, usize::MAX);
            assert_eq!(
                served.iter().map(|b| b.hash).collect::<Vec<_>>(),
                [blocks[1].hash, blocks[2].hash]
            );
            assert!(chain.get_blocks().iter().all(|block| !block.is_slim()));
        }

        /// A slim copy drops each transaction's `data` as well as its signature, and
        /// readers still return the data from the block store.
        #[test]
        fn test_slim_blocks_drop_transaction_data() {
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let payload = vec![0xab; 4096];
            let mut blocks = vec![genesis_block()];
            for number in 1..=5u64 {
                let txs = if number == 2 {
                    let tx = Transaction::with_data(
                        account.address(),
                        RECEIVER,
                        0,
                        FEE,
                        0,
                        payload.clone(),
                        100_000,
                    )
                    .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                    .sign_pq(&account)
                    .expect("ML-DSA signing");
                    vec![tx]
                } else {
                    vec![]
                };
                let parent = blocks.last().unwrap().hash;
                let block = block_with_work(vec![parent], number, 1, txs);
                blocks.push(with_header_signature(block));
            }
            let chain = slim_test_chain(dir.path(), &blocks, account.address());

            // Block 2 is three below block 5, and `assert_served_in_full` looks for
            // the transaction there.
            {
                let data = chain.blocks_read();
                let held = &data.blocks[data.block_by_hash[&blocks[2].hash]];
                assert!(held.is_slim());
                assert!(held.transactions[0].data.is_empty());
                assert_eq!(held.slim_bytes(), 0);
            }
            let tx_hash = blocks[2].transactions[0].hash;
            let (_, served, _) = chain.get_transaction_by_hash(&tx_hash).unwrap();
            assert_eq!(served.data, payload);
            assert_served_in_full(&chain, &blocks);
        }

        /// An address's history holds transactions in slim blocks, before a restart
        /// and after it.
        #[test]
        fn test_address_history_covers_slim_blocks() {
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let blocks = slim_test_blocks(&account);
            let chain = slim_test_chain(dir.path(), &blocks, account.address());
            assert!(slim_in_memory(&chain, &blocks)[2]);
            let before = chain.address_transactions(&RECEIVER, 50);
            assert_eq!(before.len(), 1);
            assert_eq!(before[0].hash, blocks[2].transactions[0].hash);
            assert_eq!(before[0].block_hash, blocks[2].hash);
            assert_eq!((before[0].block_number, before[0].value), (2, 100));
            drop(chain);

            let chain = slim_test_open(reopen(dir.path()));
            assert_eq!(chain.address_transactions(&RECEIVER, 50), before);
        }

        /// A restart loads the same chain: tip, applied order, counts, indexes and
        /// DAG. Old blocks are slim from the start, recent ones are full, and
        /// slimming goes on as blocks arrive.
        #[test]
        fn test_restart_loads_old_blocks_slim_and_the_same_chain() {
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let mut blocks = slim_test_blocks(&account);
            let before = chain_summary(&slim_test_chain(dir.path(), &blocks, account.address()));
            assert_eq!(before.applied.len(), 9);
            assert_eq!(before.latest, Some(blocks[8].hash));

            let mut chain = slim_test_open(reopen(dir.path()));
            assert_eq!(chain_summary(&chain), before);
            assert_eq!(
                slim_in_memory(&chain, &blocks),
                [false, true, true, true, true, true, false, false, false]
            );
            assert_served_in_full(&chain, &blocks);

            // Block 9 leaves block 6 three below the highest.
            let next = with_header_signature(block_with_work(vec![blocks[8].hash], 9, 1, vec![]));
            block_on(chain.add_block_unchecked(next.clone())).unwrap();
            blocks.push(next);
            assert_eq!(
                slim_in_memory(&chain, &blocks),
                [false, true, true, true, true, true, true, false, false, false]
            );
            assert_served_in_full(&chain, &blocks);
            let before = chain_summary(&chain);
            drop(chain);

            // The node's own depth is far more than ten blocks: the same chain,
            // with every block in full.
            let chain = Blockchain::with_storage(reopen(dir.path())).unwrap();
            assert_eq!(
                chain.blocks_read().slim_depth,
                Some(crate::blockchain::SLIM_DEPTH)
            );
            assert_eq!(chain_summary(&chain), before);
            assert_eq!(slim_in_memory(&chain, &blocks), [false; 10]);
            assert_served_in_full(&chain, &blocks);
        }

        /// A restart reads the slim block index and loads the same chain, block for
        /// block, as a restart that reads the full blocks. An index missing a
        /// stored block (one an older binary wrote) is not trusted: the restart
        /// reads the full blocks and writes the missing record.
        #[test]
        fn test_restart_from_the_slim_index_matches_a_full_read() {
            use crate::storage::{slim_block_key, SLIM_INDEX_KEY};
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let blocks = slim_test_blocks(&account);
            let before = chain_summary(&slim_test_chain(dir.path(), &blocks, account.address()));
            let held = |chain: &Blockchain| -> Vec<Vec<u8>> {
                chain.blocks_read().blocks.iter().map(block_bytes).collect()
            };

            // The first start marked the empty index built, so this one reads it.
            let db = reopen(dir.path());
            assert!(db.get_raw(SLIM_INDEX_KEY).unwrap().is_some());
            let chain = slim_test_open(db);
            assert_eq!(chain_summary(&chain), before);
            assert_served_in_full(&chain, &blocks);
            let from_index = held(&chain);
            drop(chain);

            // Without the mark it reads the full blocks, and marks the index again.
            let db = reopen(dir.path());
            db.remove_raw(SLIM_INDEX_KEY).unwrap();
            let chain = slim_test_open(db.clone());
            assert_eq!(chain_summary(&chain), before);
            assert_eq!(held(&chain), from_index);
            assert!(db.get_raw(SLIM_INDEX_KEY).unwrap().is_some());
            drop(chain);

            // A block with no slim record.
            let key = slim_block_key(4, &blocks[4].hash);
            assert!(db.remove_raw(&key).unwrap());
            drop(db);
            let db = reopen(dir.path());
            let chain = slim_test_open(db.clone());
            assert_eq!(chain_summary(&chain), before);
            assert_eq!(held(&chain), from_index);
            assert_served_in_full(&chain, &blocks);
            assert!(db.get_raw(&key).unwrap().is_some());
        }

        /// A slim record that does not decode is not dropped with its block, even
        /// for a block nothing else names (a side block that is not applied): the
        /// node reads the full blocks instead and writes the record again.
        #[test]
        fn test_a_slim_record_that_does_not_decode_is_rewritten() {
            use crate::storage::slim_block_key;
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let blocks = slim_test_blocks(&account);
            let mut chain = slim_test_chain(dir.path(), &blocks, account.address());
            let side = with_header_signature(block_with_work(vec![blocks[0].hash], 1, 2, vec![]));
            block_on(chain.add_block_unchecked(side.clone())).unwrap();
            assert!(!chain.is_block_applied(&side.hash));
            let before = chain_summary(&chain);
            drop(chain);

            let db = reopen(dir.path());
            let key = slim_block_key(1, &side.hash);
            assert!(db.get_raw(&key).unwrap().is_some());
            let mut batch = db.begin_batch();
            batch.put_raw(key.clone(), vec![0xff; 7]);
            db.commit_batch(batch).unwrap();
            let chain = slim_test_open(db.clone());
            assert_eq!(chain_summary(&chain), before);
            assert!(chain.has_block_hash(&side.hash));
            let record = db.get_raw(&key).unwrap().unwrap();
            assert!(bincode::deserialize::<Block>(&record).is_ok());
        }

        /// The block records are gone but the applied-block log is not. The node
        /// refuses to start a new chain over the old chain's state.
        #[test]
        fn test_an_applied_log_without_blocks_is_refused() {
            use crate::storage::{key_prefix, make_key};
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let blocks = slim_test_blocks(&account);
            drop(slim_test_chain(dir.path(), &blocks, account.address()));

            let db = reopen(dir.path());
            for tag in [key_prefix::BLOCK, key_prefix::SLIM_BLOCK] {
                for (key, _) in db.scan_prefix_collect(&make_key(tag, &[])) {
                    assert!(db.remove_raw(&key).unwrap());
                }
            }
            let err = match Blockchain::with_storage(db) {
                Ok(_) => panic!("a chain with an applied-block log and no blocks started"),
                Err(e) => e,
            };
            assert!(err.to_string().contains("holds no blocks"), "{}", err);
        }

        /// What makes the slim index untrusted at startup: an applied block it does
        /// not hold, or a parent it does not hold whose full block is stored. A
        /// parent that is not stored at all (below a restored snapshot) is not.
        #[test]
        fn test_slim_index_gap() {
            let dir = tempfile::tempdir().unwrap();
            let db = Database::open(dir.path().join("db")).unwrap();
            let store = crate::storage::BlockStore::new(&db);
            let account = crate::pqc::PqAccount::new_dilithium3();
            let blocks = slim_test_blocks(&account);
            let gap = |loaded: &[Block], applied: &[Hash]| {
                Blockchain::slim_index_gap(loaded, applied, &store).unwrap()
            };

            // Blocks 2 to 8 are loaded and applied. Block 1 is not stored.
            let loaded = &blocks[2..];
            let applied: Vec<Hash> = loaded.iter().map(|b| b.hash).collect();
            assert_eq!(gap(loaded, &applied), None);

            store.put(&blocks[1]).unwrap();
            assert_eq!(gap(loaded, &applied), Some(blocks[1].hash));
            assert_eq!(gap(&blocks[1..], &applied), None);
            assert_eq!(gap(&blocks[3..], &applied), Some(blocks[2].hash));
        }

        /// Blocks far inside `SLIM_DEPTH` are slimmed, oldest first, once the full
        /// ones hold more signature bytes than the limit, so memory does not follow
        /// the transaction rate. A restart keeps to the same limit, and readers
        /// return every block in full.
        #[test]
        fn test_full_blocks_stay_within_the_signature_limit() {
            let dir = tempfile::tempdir().unwrap();
            let account = crate::pqc::PqAccount::new_dilithium3();
            let mut blocks = slim_test_blocks(&account);
            let kind = crate::pqc::PqAccountType::MlDsa87;
            let one = kind.signature_size() + kind.public_key_size();
            let open = |db| {
                let depth = crate::blockchain::SLIM_DEPTH;
                Blockchain::with_storage_and_slim_limits(db, depth, 3 * one).unwrap()
            };
            let held = |chain: &Blockchain| {
                let data = chain.blocks_read();
                let held: usize = data.blocks.iter().map(Block::slim_bytes).sum();
                assert_eq!(held, data.full_slim_bytes);
                held
            };

            let mut chain = open(Arc::new(Database::open(dir.path().join("db")).unwrap()));
            chain.set_balance(account.address(), 10 * FEE).unwrap();
            for block in &blocks {
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
                assert!(held(&chain) <= 3 * one);
            }
            // Genesis has no signature to drop; blocks 6, 7 and 8 fill the limit.
            let newest_three = [false, true, true, true, true, true, false, false, false];
            assert_eq!(slim_in_memory(&chain, &blocks), newest_three);
            assert_served_in_full(&chain, &blocks);

            // A block that arrives late on an old parent does not stay in full.
            let late = with_header_signature(block_with_work(vec![blocks[0].hash], 1, 2, vec![]));
            block_on(chain.add_block_unchecked(late.clone())).unwrap();
            assert_eq!(slim_in_memory(&chain, std::slice::from_ref(&late)), [true]);
            assert_eq!(slim_in_memory(&chain, &blocks), newest_three);
            let before = chain_summary(&chain);
            drop(chain);

            let mut chain = open(reopen(dir.path()));
            assert_eq!(chain_summary(&chain), before);
            assert_eq!(slim_in_memory(&chain, &blocks), newest_three);
            assert_eq!(held(&chain), 3 * one);

            let next = with_header_signature(block_with_work(vec![blocks[8].hash], 9, 1, vec![]));
            block_on(chain.add_block_unchecked(next.clone())).unwrap();
            blocks.push(next);
            assert_eq!(
                slim_in_memory(&chain, &blocks),
                [false, true, true, true, true, true, true, false, false, false]
            );
            assert_eq!(held(&chain), 3 * one);
        }

        /// A chain without a database has nowhere to read a block back from, so it
        /// never slims one, however far below the highest.
        #[test]
        fn test_chain_without_a_database_never_slims() {
            let genesis = genesis_block();
            let mut chain = Blockchain::new();
            assert_eq!(chain.blocks_read().slim_depth, None);
            block_on(chain.add_block_unchecked(genesis.clone())).unwrap();
            let mut blocks = vec![genesis];
            for number in 1..=crate::blockchain::SLIM_DEPTH + 5 {
                let parent = blocks.last().unwrap().hash;
                let block = with_header_signature(block_with_work(vec![parent], number, 1, vec![]));
                block_on(chain.add_block_unchecked(block.clone())).unwrap();
                blocks.push(block);
            }
            assert!(slim_in_memory(&chain, &blocks).iter().all(|slim| !slim));
            let first = chain.get_block_by_number(1).unwrap();
            assert_eq!(block_bytes(&first), block_bytes(&blocks[1]));
        }
    }

    /// Add a block as if all its transactions had applied.
    fn push_applied(chain: &Blockchain, block: Block) {
        let mut data = chain.blocks_write();
        let (idx, txs) = (data.blocks.len(), block.transactions.len());
        data.push(block);
        for tx_idx in 0..txs {
            data.index_tx(idx, tx_idx);
        }
    }

    /// TPS by a scan over every block: the transactions of those less than `duration`
    /// seconds old, over `duration`.
    fn tps_by_scan(blocks: &[Block], now: u64, duration: u64) -> f64 {
        if duration == 0 {
            return 0.0;
        }
        let txs: usize = blocks
            .iter()
            .filter(|b| now.saturating_sub(b.header.timestamp) < duration)
            .map(|b| b.transactions.len())
            .sum();
        txs as f64 / duration as f64
    }

    /// The TPS window is at most an hour, whatever the caller asks for.
    #[test]
    fn tps_window_is_at_most_an_hour() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let chain = Blockchain::new();
        for (number, age, txs) in [(1, 7200, 500), (2, 100, 100), (3, 50, 100)] {
            let mut header = BlockHeader::new(
                vec![],
                number,
                StreamType::StreamA,
                1,
                crate::blockchain::MIN_BASE_FEE_PER_GAS,
            );
            header.timestamp = now - age;
            let txs = (0..txs)
                .map(|n| Transaction::new(Address::zero(), Address::zero(), n, 0, number))
                .collect();
            push_applied(&chain, Block::new(header, txs));
        }
        // The two blocks of the last hour hold 200 transactions.
        assert_eq!(chain.get_tps(u64::MAX), 200.0 / 3600.0);
    }

    /// The stream and time indexes answer public RPCs (stream counts, newest blocks
    /// per stream, TPS). They must give what a scan over every block gives, with
    /// blocks added out of number order, repeated numbers and future timestamps.
    #[test]
    fn test_stream_and_time_indexes_match_a_full_scan() {
        let unix_now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let chain = Blockchain::new();
        let streams = [
            StreamType::StreamA,
            StreamType::StreamB,
            StreamType::StreamC,
        ];
        let start = unix_now();
        let mut all = Vec::new();
        for i in 0..60u64 {
            let mut header = BlockHeader::new(
                vec![],
                (i * 37) % 23,
                streams[(i % 3) as usize],
                1,
                crate::blockchain::MIN_BASE_FEE_PER_GAS,
            );
            // From 200 s ago to 9 s ahead.
            header.timestamp = start - 200 + (i * 53) % 210;
            let txs = (0..i % 4)
                .map(|n| Transaction::new(Address::zero(), Address::zero(), n as u128, 0, i))
                .collect();
            let block = Block::new(header, txs);
            all.push(block.clone());
            push_applied(&chain, block);
        }

        for (slot, stream) in streams.into_iter().enumerate() {
            let in_stream: Vec<&Block> = all
                .iter()
                .filter(|b| b.header.stream_type == stream)
                .collect();
            assert_eq!(chain.stream_block_counts()[slot], in_stream.len() as u64);
            for count in [0, 1, 5, 100] {
                let mut expected = in_stream.clone();
                expected.sort_by_key(|b| std::cmp::Reverse(b.header.block_number));
                expected.truncate(count);
                let expected: Vec<_> = expected.iter().map(|b| b.hash).collect();
                let got: Vec<_> = chain
                    .latest_stream_blocks(stream, count)
                    .iter()
                    .map(|b| b.hash)
                    .collect();
                assert_eq!(got, expected, "stream {stream:?}, count {count}");
            }
        }

        for duration in [0, 30, 100, 1000] {
            let before = unix_now();
            let tps = chain.get_tps(duration);
            let after = unix_now();
            assert!(
                (before..=after).any(|now| tps == tps_by_scan(&all, now, duration)),
                "duration {duration}: got {tps}"
            );
        }
        assert!(chain.get_tps(1000) > 0.0, "the window holds transactions");
    }

    // ============================================================================
    // SQISIGN: WITNESS COMMITMENT AND SIGNATURE GAS (Fork 3)
    // ============================================================================

    /// A PQ-signed transfer of `value` to `to` that declares `gas_limit` and pays the
    /// minimum base fee for all of it.
    fn sqisign_transfer(
        account: &crate::pqc::PqAccount,
        to: [u8; 20],
        value: u128,
        gas_limit: u64,
        nonce: u64,
    ) -> Transaction {
        let fee = u128::from(gas_limit) * crate::blockchain::MIN_BASE_FEE_PER_GAS;
        Transaction::with_data(account.address(), to, value, fee, nonce, vec![], gas_limit)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(account)
            .expect("PQ signing")
    }

    #[test]
    fn test_sqisign_transaction_must_pay_for_its_signature() {
        let blockchain = Blockchain::new();
        let account = crate::pqc::PqAccount::new_sqisign3();
        let needed = crate::blockchain::NATIVE_TRANSFER_GAS + 790_000;

        let cheap = sqisign_transfer(&account, [2u8; 20], 1, 21_000, 0);
        assert_eq!(crate::blockchain::signature_surcharge(&cheap), 790_000);
        let err = blockchain.precheck_transaction(&cheap).unwrap_err();
        assert!(err.to_string().contains(&needed.to_string()), "{}", err);

        let paid = sqisign_transfer(&account, [2u8; 20], 1, needed, 0);
        assert!(blockchain.precheck_transaction(&paid).is_ok());

        // ML-DSA-65 pays nothing above the base.
        let ml_dsa = crate::pqc::PqAccount::new_dilithium3();
        let tx = Transaction::new(ml_dsa.address(), [2u8; 20], 1, MIN_FEE, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&ml_dsa)
            .expect("ML-DSA signing");
        assert_eq!(crate::blockchain::signature_surcharge(&tx), 0);
        assert!(blockchain.precheck_transaction(&tx).is_ok());

        // ML-DSA-87 pays what its verification costs above the base, and must
        // declare it.
        let l87 = crate::pqc::PqAccount::new_ml_dsa_87();
        let surcharge = crate::pqc::PqAccountType::MlDsa87.verification_gas()
            - crate::pqc::SIGNATURE_GAS_IN_BASE;
        let cheap = sqisign_transfer(&l87, [2u8; 20], 1, 21_000, 0);
        assert_eq!(crate::blockchain::signature_surcharge(&cheap), surcharge);
        assert!(blockchain.precheck_transaction(&cheap).is_err());
        let paid = sqisign_transfer(
            &l87,
            [2u8; 20],
            1,
            crate::blockchain::NATIVE_TRANSFER_GAS + surcharge,
            0,
        );
        assert!(blockchain.precheck_transaction(&paid).is_ok());
    }

    #[test]
    fn test_sqisign_transfer_is_charged_the_surcharge() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let account = crate::pqc::PqAccount::new_sqisign3();
        // Declares more than it needs; it is charged 21,000 + 790,000 only.
        let tx = sqisign_transfer(&account, [2u8; 20], 100, 1_000_000, 0);
        let charged = 811_000 * crate::blockchain::MIN_BASE_FEE_PER_GAS;
        blockchain
            .set_balance(account.address(), 1000 + tx.fee)
            .unwrap();

        let header = BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = with_work(&blockchain, Block::new(header, vec![tx.clone()]));
        futures::executor::block_on(blockchain.add_block_unchecked(block)).unwrap();

        assert_eq!(
            blockchain.get_balance(account.address()),
            1000 + tx.fee - 100 - charged
        );
        assert_eq!(blockchain.get_balance([2u8; 20]), 100);
    }

    /// SQIsign signatures are malleable: anyone can turn one into another valid one.
    /// The transaction hash leaves signatures out, so it does not change; the block
    /// hash covers the witness, so the rewritten block no longer carries its work.
    #[test]
    fn test_rewritten_signature_breaks_the_block_hash() {
        let mut blockchain = Blockchain::new();
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        futures::executor::block_on(blockchain.add_block_unchecked(genesis)).unwrap();

        let account = crate::pqc::PqAccount::new_sqisign3();
        let tx = sqisign_transfer(&account, [2u8; 20], 1, 811_000, 0);
        let header = BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
        let block = seal(&blockchain, Block::new(header, vec![tx]));
        assert!(blockchain.validate_block_enhanced(&block).is_ok());

        let mut rewritten = block.clone();
        let tx = &mut rewritten.transactions[0];
        tx.pq_signature.as_mut().unwrap().signature[203] ^= 0x80;
        assert!(crate::pqc::PqAccount::verify_signature(
            crate::pqc::SignaturePurpose::Transaction,
            &tx.hash,
            tx.pq_signature.as_ref().unwrap()
        ));
        assert_eq!(tx.calculate_hash(), block.transactions[0].hash);
        assert_ne!(tx.witness_hash(), block.transactions[0].witness_hash());
        assert_ne!(rewritten.calculate_hash(), block.hash);
        assert!(matches!(
            blockchain.validate_block_enhanced(&rewritten),
            Err(BlockValidationError::InvalidBlockHash { .. })
        ));
    }

    /// TX-13: from Fork 5 on, a block whose transaction fills a classical signature
    /// field beside its post-quantum signature is invalid. Below it the block is
    /// valid; the mempool refuses the transaction at any height.
    #[test]
    fn test_unused_signature_fields_are_refused_from_fork5() {
        use crate::consensus::forks::ForkSchedule;
        let forks =
            ForkSchedule::for_chain(crate::types::DEFAULT_CHAIN_ID + 1, Some(2), None, None)
                .unwrap();
        let mut chain = Blockchain::new();
        chain.set_forks(forks);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let mut parent = genesis.hash;
        futures::executor::block_on(chain.add_block_unchecked(genesis)).unwrap();

        let account = crate::pqc::PqAccount::new_dilithium3();
        chain
            .set_balance(account.address(), 10 * (MIN_FEE + 1))
            .unwrap();
        let fills: [fn(&mut Transaction); 3] = [
            |tx| tx.signature = vec![0],
            |tx| tx.public_key = vec![0],
            |tx| {
                tx.ecdsa_signature = Some(crate::blockchain::EcdsaSignature {
                    r: [0u8; 32],
                    s: [0u8; 32],
                    v: 0,
                })
            },
        ];
        const REFUSAL: &str = "classical signature fields must be empty";

        for (number, under_fork5) in [(1, false), (2, true), (3, true)] {
            let clean = sqisign_transfer(&account, [2u8; 20], 1, 21_000, number - 1);
            let block = |chain: &Blockchain, tx: Transaction| {
                let mut header =
                    BlockHeader::new(vec![parent], number, StreamType::StreamA, 4, 1_000_000_000);
                header.hash_version = forks.rules_version(number);
                seal(chain, Block::new(header, vec![tx]))
            };
            let mut padded = fills.iter().map(|fill| {
                let mut tx = clean.clone();
                fill(&mut tx);
                tx
            });
            let next = if under_fork5 {
                for tx in padded {
                    let pool = chain.precheck_transaction(&tx).unwrap_err();
                    assert!(pool.to_string().contains(REFUSAL), "{pool}");
                    let block = block(&chain, tx);
                    let error =
                        futures::executor::block_on(chain.add_block_for_sync(block)).unwrap_err();
                    assert!(error.to_string().contains(REFUSAL), "{error}");
                }
                clean
            } else {
                padded.next().unwrap()
            };
            let block = block(&chain, next);
            parent = block.hash;
            assert!(futures::executor::block_on(chain.add_block_for_sync(block)).unwrap());
        }
        assert_eq!(chain.latest_block_number(), 3);
        assert_eq!(chain.get_balance([2u8; 20]), 3);
    }

    /// TX-14: from Fork 5 on, a block whose transaction declares less than 21,000 gas
    /// is invalid. Below it the block is valid; the mempool refuses the transaction
    /// at any height, without blaming the peer that sent it.
    #[test]
    fn test_gas_limit_below_a_transfer_is_refused_from_fork5() {
        use crate::consensus::forks::ForkSchedule;
        let forks =
            ForkSchedule::for_chain(crate::types::DEFAULT_CHAIN_ID + 1, Some(2), None, None)
                .unwrap();
        let mut chain = Blockchain::new();
        chain.set_forks(forks);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let mut parent = genesis.hash;
        futures::executor::block_on(chain.add_block_unchecked(genesis)).unwrap();

        let account = crate::pqc::PqAccount::new_dilithium3();
        chain
            .set_balance(account.address(), 10 * (MIN_FEE + 1))
            .unwrap();
        const REFUSAL: &str = "is below the minimum of 21000";

        // (number, gas limit, valid in a block)
        let cases = [
            (1, 1, true),
            (2, 1, false),
            (2, 20_999, false),
            (2, 21_000, true),
            (3, 20_999, false),
        ];
        for (number, gas_limit, valid) in cases {
            let tx = sqisign_transfer(&account, [2u8; 20], 1, gas_limit, number - 1);
            let pool = chain.precheck_transaction(&tx);
            if gas_limit < 21_000 {
                assert!(
                    matches!(&pool, Err(crate::error::BlockchainError::PoolRejected(reason))
                        if reason.contains(REFUSAL)),
                    "{pool:?}"
                );
            } else {
                assert!(pool.is_ok(), "{pool:?}");
            }

            let mut header =
                BlockHeader::new(vec![parent], number, StreamType::StreamA, 4, 1_000_000_000);
            header.hash_version = forks.rules_version(number);
            let block = seal(&chain, Block::new(header, vec![tx]));
            let hash = block.hash;
            let added = futures::executor::block_on(chain.add_block_for_sync(block));
            if valid {
                assert!(added.unwrap(), "{number}, {gas_limit}");
                parent = hash;
            } else {
                let error = added.unwrap_err().to_string();
                assert!(error.contains(REFUSAL), "{error}");
            }
        }
        assert_eq!(chain.latest_block_number(), 2);
        assert_eq!(chain.get_balance([2u8; 20]), 2);
    }

    /// TX-15: from Fork 6 on, a block whose transaction declares less gas than its
    /// data and signature need (`data_and_signature_gas`) is invalid. Below it the
    /// block is valid. The mempool refuses the transaction at any height (its own
    /// test is in `mining.rs`).
    #[test]
    fn test_gas_limit_below_data_and_signature_is_refused_from_fork6() {
        use crate::consensus::forks::ForkSchedule;
        let forks =
            ForkSchedule::for_chain(crate::types::DEFAULT_CHAIN_ID + 1, Some(1), Some(3), None)
                .unwrap();
        let mut chain = Blockchain::new();
        chain.set_forks(forks);
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let mut parent = genesis.hash;
        futures::executor::block_on(chain.add_block_unchecked(genesis)).unwrap();

        let account = crate::pqc::PqAccount::new_dilithium3();
        chain
            .set_balance(account.address(), 20 * (MIN_FEE + 1))
            .unwrap();
        const REFUSAL: &str = "this transaction's data and signature need";
        // 100 non-zero bytes need 21,000 + 1,600 gas, 100 zero bytes 21,000 + 400.
        let (ones, zeros) = (vec![1u8; 100], vec![0u8; 100]);

        // (number, data, gas limit, valid in a block)
        let cases = [
            (1, &ones, 21_000, true),
            (2, &ones, 22_599, true),
            (3, &ones, 22_599, false),
            (3, &ones, 22_600, true),
            (4, &zeros, 21_399, false),
            (4, &zeros, 21_400, true),
        ];
        let mut nonce = 0;
        for (number, data, gas_limit, valid) in cases {
            let fee = u128::from(gas_limit) * crate::blockchain::MIN_BASE_FEE_PER_GAS;
            let tx = Transaction::with_data(
                account.address(),
                [2u8; 20],
                1,
                fee,
                nonce,
                data.clone(),
                gas_limit,
            )
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&account)
            .expect("PQ signing");
            let mut header =
                BlockHeader::new(vec![parent], number, StreamType::StreamA, 4, 1_000_000_000);
            header.hash_version = forks.rules_version(number);
            let block = seal(&chain, Block::new(header, vec![tx]));
            let hash = block.hash;
            let added = futures::executor::block_on(chain.add_block_for_sync(block));
            if valid {
                assert!(added.unwrap(), "{number}, {gas_limit}");
                parent = hash;
                nonce += 1;
            } else {
                let error = added.unwrap_err().to_string();
                assert!(error.contains(REFUSAL), "{error}");
            }
        }
        assert_eq!(chain.latest_block_number(), 4);
    }

    /// Each witness field moves the witness hash, and moving bytes between two
    /// variable fields does too.
    #[test]
    fn test_witness_hash_covers_every_witness_field() {
        let account = crate::pqc::PqAccount::new_dilithium3();
        let tx = Transaction::new(account.address(), [2u8; 20], 1, MIN_FEE, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&account)
            .expect("ML-DSA signing");
        let base = tx.witness_hash();

        let mut a = tx.clone();
        a.pq_signature.as_mut().unwrap().signature[0] ^= 1;
        let mut b = tx.clone();
        b.pq_signature.as_mut().unwrap().public_key[0] ^= 1;
        let mut c = tx.clone();
        c.pq_signature.as_mut().unwrap().account_type = crate::pqc::PqAccountType::SqiSign3;
        let mut d = tx.clone();
        d.pq_signature = None;
        let mut h = tx.clone();
        h.pq_signature.as_mut().unwrap().account_type = crate::pqc::PqAccountType::MlDsa87;
        let mut e = tx.clone();
        e.signature = vec![1];
        let mut f = tx.clone();
        f.public_key = vec![1];
        let mut g = tx.clone();
        g.ecdsa_signature = Some(crate::blockchain::EcdsaSignature {
            r: [0u8; 32],
            s: [0u8; 32],
            v: 0,
        });
        let hashes = [
            base,
            a.witness_hash(),
            b.witness_hash(),
            c.witness_hash(),
            d.witness_hash(),
            e.witness_hash(),
            f.witness_hash(),
            g.witness_hash(),
            h.witness_hash(),
        ];
        for (i, x) in hashes.iter().enumerate() {
            for y in &hashes[i + 1..] {
                assert_ne!(x, y);
            }
        }
        // The transaction hash leaves all of it out.
        for t in [&a, &b, &c, &d, &e, &f, &g, &h] {
            assert_eq!(t.calculate_hash(), tx.hash);
        }
    }

    /// A database-backed chain with an EVM, and the database.
    fn chain_with_database() -> (
        Blockchain,
        std::sync::Arc<crate::storage::Database>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let db =
            std::sync::Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
        let mut chain = Blockchain::with_storage(db.clone()).unwrap();
        chain.evm_enabled = true;
        chain.evm_executor = Some(crate::evm::EvmTransactionExecutor::with_database(
            db.clone(),
        ));
        (chain, db, dir)
    }

    fn filler(n: usize) -> Address {
        let mut bytes = [0xee; 20];
        bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Address(bytes)
    }

    /// With a database the account cache is a copy, so when it is full a new
    /// account empties it, and a reader that misses gets the account from the
    /// database. An account already cached does not empty it.
    #[test]
    fn a_full_account_cache_starts_over() {
        let (mut chain, _db, _dir) = chain_with_database();
        let kept = Address([0x42; 20]);
        chain.set_balance(kept, 5).unwrap();
        chain.set_nonce(kept, 2).unwrap();
        let state = crate::blockchain::AccountState {
            balance: 0,
            nonce: 0,
        };
        for n in 0..crate::blockchain::MAX_CACHED_ACCOUNTS - 1 {
            chain.cache_insert(filler(n), state);
        }
        assert_eq!(chain.accounts.len(), crate::blockchain::MAX_CACHED_ACCOUNTS);

        chain.cache_insert(
            kept,
            crate::blockchain::AccountState {
                balance: 5,
                nonce: 2,
            },
        );
        assert_eq!(chain.accounts.len(), crate::blockchain::MAX_CACHED_ACCOUNTS);
        chain.cache_insert(filler(crate::blockchain::MAX_CACHED_ACCOUNTS), state);
        assert_eq!(chain.accounts.len(), 1);

        let read = chain.committed_account(kept);
        assert_eq!((read.balance, read.nonce), (5, 2));
        assert_eq!(chain.get_balance(kept), 5);
    }

    /// Without a database the cache holds the state itself and is never emptied.
    #[test]
    fn without_a_database_the_account_cache_is_kept() {
        let chain = Blockchain::new();
        let state = crate::blockchain::AccountState {
            balance: 1,
            nonce: 0,
        };
        for n in 0..=crate::blockchain::MAX_CACHED_ACCOUNTS {
            chain.cache_insert(filler(n), state);
        }
        assert_eq!(
            chain.accounts.len(),
            crate::blockchain::MAX_CACHED_ACCOUNTS + 1
        );
        assert_eq!(chain.get_balance(filler(0)), 1);
    }

    /// Setting one field of an account the cache no longer holds keeps the other
    /// from the database. It used to be cached as 0 and served to RPC readers.
    #[test]
    fn setting_a_nonce_keeps_a_balance_the_cache_lost() {
        let (mut chain, _db, _dir) = chain_with_database();
        let account = Address([0x43; 20]);
        chain.set_balance(account, 7).unwrap();
        chain.accounts.clear();
        chain.set_nonce(account, 3).unwrap();
        let cached = *chain.accounts.get(&account).unwrap();
        assert_eq!((cached.balance, cached.nonce), (7, 3));

        chain.accounts.clear();
        chain.set_balance(account, 9).unwrap();
        let cached = *chain.accounts.get(&account).unwrap();
        assert_eq!((cached.balance, cached.nonce), (9, 3));
    }

    /// With a database the EVM reads accounts from it, so committed accounts are
    /// not copied into the EVM's memory as well. Without one they are.
    #[test]
    fn committed_accounts_reach_evm_memory_only_without_a_database() {
        let account = Address([0x44; 20]);
        let (mut chain, _db, _dir) = chain_with_database();
        chain.cache_account(account, Some(8), Some(1));
        let executor = chain.evm_executor().unwrap();
        assert_eq!(executor.state().get_balance(account), 0);
        assert_eq!(executor.get_account_balance(account), 0);

        let mut chain = Blockchain::with_evm(true);
        chain.cache_account(account, Some(8), Some(1));
        let executor = chain.evm_executor().unwrap();
        assert_eq!(executor.state().get_balance(account), 8);
        assert_eq!(executor.state().get_nonce(account), 1);
    }

    /// A locator walk stops below the lowest score of a locator block this node
    /// holds, and does not start if it holds none, instead of walking to genesis.
    #[test]
    fn a_locator_walk_stops_at_the_locators_depth() {
        use crate::types::Hash;
        use std::cell::Cell;
        // A selected chain of 10,000 blocks: block i has score i + 1.
        let block = |i: u64| {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&i.to_le_bytes());
            Hash(hash)
        };
        let index = |hash: &Hash| {
            let i = u64::from_le_bytes(hash.0[..8].try_into().unwrap());
            (i < 10_000 && hash.0[8..] == [0u8; 24]).then_some(i)
        };
        let side = Hash([0xee; 32]); // held, off the selected chain
        let steps = Cell::new(0u64);
        let walk = |locator: &[Hash]| {
            steps.set(0);
            crate::blockchain::newest_shared_block(
                block(9_999),
                locator,
                |hash| {
                    if *hash == side {
                        Some(9_996)
                    } else {
                        index(hash).map(|i| i + 1)
                    }
                },
                |hash| {
                    steps.set(steps.get() + 1);
                    index(hash).and_then(|i| i.checked_sub(1)).map(block)
                },
            )
        };

        assert_eq!(walk(&[block(9_000), block(0)]), Some(block(9_000)));
        assert_eq!(steps.get(), 999);
        // None held: no walk at all.
        assert_eq!(walk(&[Hash([0xaa; 32]), Hash([0xbb; 32])]), None);
        assert_eq!(steps.get(), 0);
        // Only a block off this chain is held: the walk stops at its score.
        assert_eq!(walk(&[Hash([0xaa; 32]), side]), None);
        assert_eq!(steps.get(), 4);
    }
}
