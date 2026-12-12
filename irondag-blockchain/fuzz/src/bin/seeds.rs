//! Writes a starting corpus for each fuzz target into `corpus/<target>/`: real
//! signed transactions, a mined and signed block, P2P messages carrying them,
//! k-cluster DAG recipes, and valid ML-DSA, SLH-DSA and SQIsign signatures.
//! Run from the fuzz directory: `cargo run --release --bin seeds`.

use irondag::blockchain::{Block, BlockHeader, Transaction};
use irondag::network::{NetworkMessage, TimestampedMessage};
use irondag::pqc::accounts::{PqAccount, PqAccountType, SignaturePurpose};
use irondag::types::{Address, Hash, StreamType, DEFAULT_CHAIN_ID};
use std::fs;
use std::path::Path;

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("corpus").join(target);
    fs::create_dir_all(&dir).expect("create corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed");
}

fn transaction(account: &PqAccount, nonce: u64, data: Vec<u8>) -> Transaction {
    Transaction::with_data(
        account.address(),
        Address([7u8; 20]),
        1_000,
        1_000_000,
        nonce,
        data,
        100_000,
    )
    .with_chain_id(DEFAULT_CHAIN_ID)
    .sign_pq(account)
    .expect("PQ signing")
}

fn block(miner: &PqAccount, txs: Vec<Transaction>) -> Block {
    let stream = StreamType::StreamA;
    let mut header = BlockHeader::new(
        vec![Hash([1u8; 32])],
        1,
        stream,
        irondag::pow::initial_difficulty(stream),
        1_000,
    );
    header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
    let mut block = Block::new(header, txs);
    while !irondag::pow::meets_difficulty(&block.hash, block.header.difficulty) {
        block.header.nonce += 1;
        block.hash = block.calculate_hash();
    }
    block.header.pq_signature = Some(
        miner
            .sign(
                SignaturePurpose::BlockHeader,
                &block.header.calculate_signing_hash(),
            )
            .expect("ML-DSA signing"),
    );
    block
}

fn main() {
    let ml_dsa = PqAccount::new_dilithium3();
    let slh_dsa = PqAccount::new_sphincsplus().expect("SLH-DSA key");
    let sqisign = PqAccount::new_sqisign3();

    let txs = vec![
        transaction(&ml_dsa, 0, Vec::new()),
        transaction(&ml_dsa, 1, vec![0x60, 0x00, 0x60, 0x00, 0xf3]),
        transaction(&slh_dsa, 0, Vec::new()),
        transaction(&sqisign, 0, vec![1, 2, 3, 4]),
    ];
    for (i, tx) in txs.iter().enumerate() {
        write(
            "transaction",
            &format!("tx{i}"),
            &bincode::serialize(tx).unwrap(),
        );
    }

    let full = block(&ml_dsa, txs.clone());
    let empty = block(&ml_dsa, Vec::new());
    write("block", "full", &bincode::serialize(&full).unwrap());
    write("block", "empty", &bincode::serialize(&empty).unwrap());

    let messages = vec![
        NetworkMessage::Ping { nonce: 7 },
        NetworkMessage::NewTransaction {
            transaction: txs[0].clone(),
        },
        NetworkMessage::NewBlock {
            block: full.clone(),
        },
        NetworkMessage::Blocks {
            blocks: vec![empty.clone(), full.clone()],
        },
        NetworkMessage::RequestBlocksByHash {
            hashes: vec![full.hash, empty.hash],
        },
        NetworkMessage::Peers {
            addresses: vec!["203.0.113.5:9000".to_string()],
        },
    ];
    for (i, message) in messages.into_iter().enumerate() {
        let framed = TimestampedMessage {
            message,
            timestamp: 1_765_000_000,
        };
        write(
            "network_message",
            &format!("msg{i}"),
            &bincode::serialize(&framed).unwrap(),
        );
    }

    // k-cluster recipes: a chain, a wide fan, and a mixed DAG.
    write(
        "kcluster",
        "chain",
        &[15, 63, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
    );
    let mut fan = vec![3, 20];
    for i in 0..40u8 {
        fan.extend_from_slice(&[i % 8, (i + 3) % 8, 0, i]);
    }
    write("kcluster", "fan", &fan);
    let mut mixed = vec![15, 40];
    for i in 0..120u8 {
        mixed.extend_from_slice(&[i.wrapping_mul(37), i.wrapping_mul(11), i % 5, i]);
    }
    write("kcluster", "mixed", &mixed);

    // One valid signature per scheme: selector, public key, signature, message.
    let message = Hash([9u8; 32]);
    let ml_dsa_87 = PqAccount::new_ml_dsa_87();
    for (pick, account) in [
        (0u8, &ml_dsa),
        (1, &slh_dsa),
        (2, &sqisign),
        (3, &ml_dsa_87),
    ] {
        let signature = account
            .sign(SignaturePurpose::Transaction, &message)
            .expect("signing");
        assert_eq!(
            signature.account_type,
            [
                PqAccountType::Dilithium3,
                PqAccountType::SphincsPlus,
                PqAccountType::SqiSign3,
                PqAccountType::MlDsa87
            ][pick as usize]
        );
        let mut seed = vec![pick];
        seed.extend_from_slice(&signature.public_key);
        seed.extend_from_slice(&signature.signature);
        seed.extend_from_slice(&message.0);
        write("pq_signature", &format!("scheme{pick}"), &seed);
    }
    println!("seeds written to corpus/");
}
