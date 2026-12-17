//! A block from a peer: decode it, then run `precheck_block`, the checks every
//! peer block passes before it reaches the chain, and hash each transaction.
#![no_main]

use irondag::blockchain::{Block, Blockchain};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(block) = bincode::deserialize::<Block>(data) else {
        return;
    };
    let _ = Blockchain::precheck_block(&block, &Default::default());
    let _ = block.calculate_hash();
    for tx in &block.transactions {
        let _ = tx.calculate_hash();
        let _ = tx.witness_hash();
    }
});
