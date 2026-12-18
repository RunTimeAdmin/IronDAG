//! Red-block pruning must never select blocks on the chain for deletion. Since
//! D3b-3 it selects no stored block at all.

use irondag::blockchain::{Block, BlockHeader, Blockchain};
use irondag::storage::Database;
use irondag::types::{Hash, StreamType};
use std::sync::Arc;

/// A storage-backed chain of `len` blocks after genesis, one second apart.
fn linear_chain(dir: &std::path::Path, len: u64) -> (Blockchain, Vec<Hash>) {
    let database = Arc::new(Database::open(dir.join("db")).unwrap());
    let mut chain = Blockchain::with_storage(database).unwrap();
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * len
        - 100;
    let mut hashes = Vec::new();
    let mut parents = vec![];
    for number in 0..=len {
        let mut header = BlockHeader::new(
            parents,
            number,
            StreamType::StreamA,
            irondag::pow::initial_difficulty(StreamType::StreamA),
            1_000_000_000,
        );
        header.timestamp = start + number;
        // Fork 1: the header commits the work of the block's past.
        header.cumulative_work = chain
            .expected_cumulative_work(&header.parent_hashes, header.stream_type, header.difficulty)
            .expect("parents known");
        let block = Block::new(header, vec![]);
        let hash = block.hash;
        futures::executor::block_on(chain.add_block_unchecked(block)).unwrap();
        hashes.push(hash);
        parents = vec![hash];
    }
    (chain, hashes)
}

#[test]
fn pruning_never_selects_chain_blocks() {
    let dir = tempfile::tempdir().unwrap();
    // Longer than GhostDAG's in-memory window (~200 blocks), so early blocks have
    // left its blue set even though they are on the only chain. The finalized block
    // is `MAX_REORG_UNDO` (200) blocks below the tip.
    let (chain, hashes) = linear_chain(dir.path(), 420);

    let finalized = chain
        .get_finalized_block_number()
        .unwrap()
        .expect("chain is deep enough to have a finalized block");
    assert!(finalized > 200);

    // First pruning cycle after start scans from block 0 up to the finalized block.
    let doomed = chain.red_blocks_to_prune(0, finalized);
    let on_chain: Vec<_> = doomed.iter().filter(|(h, _)| hashes.contains(h)).collect();
    assert!(
        on_chain.is_empty(),
        "{} chain blocks selected for deletion, e.g. {:?}",
        on_chain.len(),
        on_chain.first()
    );
    assert!(doomed.is_empty());
}
