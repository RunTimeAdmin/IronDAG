//! Post-quantum signature verification cost.
//!
//! Measures what a validating node pays to check signatures:
//! 1. One verify for each transaction scheme (ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-192s).
//!    `PqAccountType::verification_gas` prices each at 60 gas per microsecond of this.
//! 2. The full consensus check of one transaction (address binding plus verify).
//! 3. A block filled to `MAX_BLOCK_SIZE` with transactions of one scheme, checked
//!    serially and in parallel with rayon, the way block validation's pre-pass runs.
//!
//! The block is one signed transaction cloned to fill it. Verification does no caching,
//! so each copy costs a full verify, and signing hundreds of SLH-DSA transactions
//! (about half a second each) would make setup take minutes.

use criterion::black_box;
use criterion::criterion_group;
use criterion::criterion_main;
use criterion::Criterion;
use irondag::blockchain::Transaction;
use irondag::blockchain::MAX_BLOCK_SIZE;
use irondag::blockchain::MAX_TRANSACTIONS_PER_BLOCK;
use irondag::pqc::PqAccount;
use irondag::pqc::SignaturePurpose;
use irondag::types::Address;
use rayon::prelude::*;
use std::time::Duration;

const CHAIN_ID: u64 = irondag::types::DEFAULT_CHAIN_ID;

fn signed_tx(account: &PqAccount) -> Transaction {
    Transaction::new(account.address(), Address([0x42; 20]), 1, 1, 0)
        .with_chain_id(CHAIN_ID)
        .sign_pq(account)
        .expect("PQ signing")
}

fn consensus_ok(tx: &Transaction) -> bool {
    tx.verify_signature_for_consensus(1, false) == Ok(true)
}

fn bench_scheme(c: &mut Criterion, name: &str, account: &PqAccount) {
    let tx = signed_tx(account);
    let sig = tx.pq_signature.clone().expect("signed");
    assert!(PqAccount::verify_signature(
        SignaturePurpose::Transaction,
        &tx.hash,
        &sig
    ));
    assert!(consensus_ok(&tx));

    let tx_bytes = bincode::serialize(&tx).expect("serialize").len();
    let per_block = (MAX_BLOCK_SIZE / tx_bytes).min(MAX_TRANSACTIONS_PER_BLOCK);
    eprintln!("{name}: {tx_bytes} bytes per transaction, {per_block} per full block");
    let block: Vec<Transaction> = vec![tx.clone(); per_block];

    let mut group = c.benchmark_group(name);
    group.bench_function("verify", |b| {
        b.iter(|| {
            PqAccount::verify_signature(
                SignaturePurpose::Transaction,
                black_box(&tx.hash),
                black_box(&sig),
            )
        })
    });
    group.bench_function("tx_consensus_check", |b| {
        b.iter(|| consensus_ok(black_box(&tx)))
    });
    group.sample_size(10);
    group.bench_function(format!("full_block_{per_block}_serial"), |b| {
        b.iter(|| black_box(&block).iter().all(consensus_ok))
    });
    group.bench_function(format!("full_block_{per_block}_rayon"), |b| {
        b.iter(|| black_box(&block).par_iter().all(consensus_ok))
    });
    group.finish();
}

fn pq_verify(c: &mut Criterion) {
    let ml_dsa = PqAccount::new_dilithium3();
    bench_scheme(c, "ml_dsa_65", &ml_dsa);
    let ml_dsa_87 = PqAccount::new_ml_dsa_87();
    bench_scheme(c, "ml_dsa_87", &ml_dsa_87);
    let slh_dsa = PqAccount::new_sphincsplus().expect("SLH-DSA keygen");
    bench_scheme(c, "slh_dsa_sha2_192s", &slh_dsa);
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(5));
    targets = pq_verify
}
criterion_main!(benches);
