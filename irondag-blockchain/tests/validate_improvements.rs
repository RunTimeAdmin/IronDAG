//! Standalone tests to validate PoW and database improvements
//! Run with: cargo test --test validate_improvements

use irondag::blockchain::{Block, BlockHeader, Transaction};
use irondag::pow;
use irondag::types::{Address, Hash, StreamType};

/// The header with the work `chain` derives for its parents committed (Fork 1).
fn with_work(chain: &irondag::blockchain::Blockchain, mut header: BlockHeader) -> BlockHeader {
    header.cumulative_work = chain
        .expected_cumulative_work(&header.parent_hashes, header.stream_type, header.difficulty)
        .expect("parents known");
    header
}

/// The LWMA difficulty adjustment converges to the target block time for a constant
/// hashrate, starting from the initial difficulty. Solve times are the expected
/// values (difficulty / hashrate), so the run is deterministic.
#[test]
fn test_lwma_converges_to_target_block_time() {
    for (stream, hashrate) in [
        (StreamType::StreamA, 2_000_000u64),
        (StreamType::StreamB, 20_000u64),
    ] {
        let target = pow::target_block_time(stream);
        let mut window: Vec<(u64, u64)> = Vec::new();
        let mut now = 1_700_000_000u64;
        let mut last_solvetime = 0u64;
        for _ in 0..400 {
            let difficulty = pow::lwma_next_difficulty(stream, &window);
            last_solvetime = (difficulty / hashrate).max(1);
            now += last_solvetime;
            window.push((now, difficulty));
            if window.len() > pow::DAA_WINDOW + 1 {
                window.remove(0);
            }
        }
        assert!(
            last_solvetime + 1 >= target && last_solvetime <= target + 1,
            "{:?}: solve time {}s after 400 blocks, target {}s",
            stream,
            last_solvetime,
            target
        );
    }
}

// =============================================================================
// SECURITY REGRESSION TESTS
// =============================================================================

/// SEC-001: Transaction with invalid signature must be rejected
///
/// This test ensures that transactions with garbage/invalid signatures
/// are properly rejected during validation, preventing unauthorized
/// transaction execution.
#[tokio::test]
async fn sec_001_invalid_signature_rejected() {
    println!("\n🔒 Testing SEC-001: Invalid signature rejection...");

    use irondag::blockchain::Blockchain;

    let mut blockchain = Blockchain::new();

    // Create genesis block first
    let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
    let genesis = Block::new(genesis_header, vec![]);
    let genesis_hash = genesis.hash;
    blockchain.add_block_unchecked(genesis).await.unwrap();

    // Create a transaction with a garbage/invalid signature
    let from = [0x01u8; 20];
    let to = [0x02u8; 20];
    let mut tx = Transaction::new(from, to, 1000, 100, 0);

    // Set a garbage signature (64 bytes of random data that won't verify)
    tx.signature = vec![0xABu8; 64];
    tx.public_key = vec![0xCDu8; 32];

    // Create a block with the invalid transaction on the real genesis block, so the
    // signature (not an unknown parent) is what gets it rejected
    let header = BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
    let block = Block::new(with_work(&blockchain, header), vec![tx]);

    // Attempt to add the block - should fail due to invalid signature
    let result = blockchain.add_block_unchecked(block).await;

    // Assert that validation returns an error (not Ok)
    assert!(
        result.is_err(),
        "Transaction with invalid signature should be rejected (SEC-001)"
    );

    // Verify the error message mentions signature
    if let Err(e) = result {
        let error_msg = format!("{}", e);
        assert!(
            error_msg.to_lowercase().contains("signature")
                || error_msg.to_lowercase().contains("invalid"),
            "Error should mention signature or invalid: {}",
            error_msg
        );
        println!("  ✅ Invalid signature correctly rejected: {}", error_msg);
    }

    println!("✅ SEC-001 passed: Invalid signatures are rejected\n");
}

/// SEC-003: Empty/missing signature must return error
///
/// This test ensures that transactions with empty signatures are
/// properly rejected, preventing unsigned transactions from being
/// processed (except for genesis/system transactions).
#[tokio::test]
async fn sec_003_empty_signature_returns_error() {
    println!("\n🔒 Testing SEC-003: Empty signature rejection...");

    use irondag::blockchain::Blockchain;

    let mut blockchain = Blockchain::new();

    // Create genesis block first
    let genesis_header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
    let genesis = Block::new(genesis_header, vec![]);
    let genesis_hash = genesis.hash;
    blockchain.add_block_unchecked(genesis).await.unwrap();

    // Create a transaction with an empty signature
    let from = Address([0x01u8; 20]);
    let to = Address([0x02u8; 20]);
    let mut tx = Transaction::new(from, to, 1000, 100, 0);

    // Set empty signature and public key
    tx.signature = vec![];
    tx.public_key = vec![];

    // Create a block with the empty signature transaction on the real genesis block
    let header = BlockHeader::new(vec![genesis_hash], 1, StreamType::StreamA, 4, 1_000_000_000);
    let block = Block::new(with_work(&blockchain, header), vec![tx]);

    // Attempt to add the block - should fail due to empty signature
    let result = blockchain.add_block_unchecked(block).await;

    // Assert that validation returns an error
    assert!(
        result.is_err(),
        "Transaction with empty signature should be rejected at non-genesis block (SEC-003)"
    );

    println!("  ✅ Empty signature correctly rejected at block 1");

    // Also test with zero-filled signature (another form of "empty")
    let mut blockchain2 = Blockchain::new();
    let genesis_header2 = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
    let genesis2 = Block::new(genesis_header2, vec![]);
    let genesis2_hash = genesis2.hash;
    blockchain2.add_block_unchecked(genesis2).await.unwrap();

    let mut tx2 = Transaction::new(from, to, 1000, 100, 1);
    tx2.signature = vec![0u8; 64]; // 64 zeros
    tx2.public_key = vec![0u8; 32];

    let header2 = BlockHeader::new(
        vec![genesis2_hash],
        1,
        StreamType::StreamA,
        4,
        1_000_000_000,
    );
    let block2 = Block::new(with_work(&blockchain2, header2), vec![tx2]);

    let result2 = blockchain2.add_block_unchecked(block2).await;
    assert!(
        result2.is_err(),
        "Transaction with zero-filled signature should be rejected (SEC-003)"
    );

    println!("  ✅ Zero-filled signature correctly rejected");
    println!("✅ SEC-003 passed: Empty signatures are rejected\n");
}

/// SEC-007: Block hash must not be circular
///
/// This test verifies that the block hash computation does NOT include
/// the block's own hash field in the calculation. This is critical to
/// prevent circular hash dependencies.
///
/// The test creates a block, computes its hash, then verifies that
/// changing the stored hash field doesn't affect the computed hash.
#[tokio::test]
async fn sec_007_block_hash_not_circular() {
    println!("\n🔒 Testing SEC-007: Block hash is not circular...");

    // Create a block with some transactions
    let header = BlockHeader::new(vec![Hash::zero()], 1, StreamType::StreamA, 4, 1_000_000_000);
    let tx = Transaction::new(Address([0x01u8; 20]), Address([0x02u8; 20]), 1000, 100, 0);
    let block = Block::new(header, vec![tx]);

    // Calculate the hash
    let hash1 = block.calculate_hash();
    println!("  Original hash: 0x{}", hex::encode(&hash1.0[..8]));

    // Verify the hash is not all zeros
    assert_ne!(hash1, Hash::zero(), "Block hash should not be all zeros");

    // Create a clone of the block and modify its stored hash field
    let mut modified_block = block.clone();
    modified_block.hash = Hash([0xFFu8; 32]); // Set to a different hash

    // Recalculate the hash of the modified block
    // If the hash computation is NOT circular, the calculated hash should be the same
    // because calculate_hash() should NOT include the stored hash field
    let hash2 = modified_block.calculate_hash();
    println!(
        "  Hash after modifying stored hash field: 0x{}",
        hex::encode(&hash2.0[..8])
    );

    // The calculated hash should be identical regardless of the stored hash value
    assert_eq!(
        hash1, hash2,
        "Block hash computation should NOT include the stored hash field (SEC-007). \
         If hash1 != hash2, the hash is circular."
    );

    println!("  ✅ Hash computation does not include stored hash field");

    // Additional verification: Check that header hash is also not circular
    let header_hash1 = block.header.calculate_header_hash();
    let modified_header = block.header.clone();
    // Header doesn't have a hash field, but let's verify calculate_header_hash
    // is deterministic
    let header_hash2 = modified_header.calculate_header_hash();
    assert_eq!(
        header_hash1, header_hash2,
        "Header hash should be deterministic"
    );

    println!("  ✅ Header hash is deterministic");
    println!("✅ SEC-007 passed: Block hash is not circular\n");
}

/// SEC-004: Invalid PQ key material returns error (not panic)
///
/// This test ensures that transactions with invalid post-quantum
/// signature material return an error rather than causing a panic.
#[tokio::test]
async fn sec_004_invalid_pq_key_returns_error() {
    println!("\n🔒 Testing SEC-004: Invalid PQ key material handling...");

    use irondag::pqc::{PqAccountType, PqSignature};

    let _blockchain = ();

    // Create a transaction with invalid PQ signature
    let from = [0x01u8; 20];
    let to = [0x02u8; 20];
    let mut tx = Transaction::new(from, to, 1000, 100, 0);

    // Set an invalid PQ signature (garbage data)
    let invalid_pq_sig = PqSignature::new(
        PqAccountType::Dilithium3,
        vec![0u8; 100], // Invalid signature data
        vec![0u8; 50],  // Invalid public key data
    );
    tx.pq_signature = Some(invalid_pq_sig);

    // Attempt to verify signature - should return Ok(false), not panic
    let result = tx.verify_signature(1);

    // Should return Ok(false) for invalid signature, not Err or panic
    assert!(
        result.is_ok(),
        "verify_signature should not panic or return Err for invalid PQ key material (SEC-004)"
    );
    assert!(
        !result.unwrap(),
        "Invalid PQ signature should return Ok(false)"
    );

    println!("  ✅ Invalid PQ key material handled gracefully (no panic)");
    println!("✅ SEC-004 passed: Invalid PQ keys return error, not panic\n");
}
