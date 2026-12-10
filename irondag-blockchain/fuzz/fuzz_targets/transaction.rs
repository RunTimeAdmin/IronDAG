//! A transaction from a peer: decode it, hash it and check its signature.
#![no_main]

use irondag::blockchain::Transaction;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(tx) = bincode::deserialize::<Transaction>(data) else {
        return;
    };
    let _ = tx.calculate_hash();
    let _ = tx.witness_hash();
    let _ = tx.verify_signature(1);
});
