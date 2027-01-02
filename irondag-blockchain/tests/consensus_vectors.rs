//! Known-answer vectors for the era-4 consensus encodings (SPEC.md, roadmap 4.2), from
//! `tests/vectors/consensus/era4.json`, and the checks that keep SPEC.md tied to the
//! code: every rule names a test that exists, and the spec states the era and chain
//! ID the code runs.

use irondag::blockchain::{Block, BlockHeader, Transaction};
use irondag::pqc::{PqAccount, PqAccountType, PqSignature};
use irondag::types::{Address, GenesisConfig, Hash, StreamType};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/consensus/era4.json")).unwrap()
}

/// Bytes from a hex string, or from `{fill, len}`.
fn bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => hex::decode(s).unwrap(),
        Value::Object(o) => {
            let fill = hex::decode(o["fill"].as_str().unwrap()).unwrap()[0];
            vec![fill; o["len"].as_u64().unwrap() as usize]
        }
        _ => panic!("not bytes: {v}"),
    }
}

fn hash(v: &Value) -> Hash {
    Hash(bytes(v).try_into().unwrap())
}

fn address(v: &Value) -> Address {
    Address(bytes(v).try_into().unwrap())
}

fn u128_of(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

/// Compare one output, naming the vector and printing the value the code gives.
fn expect(name: &str, expected: &Value, actual: &[u8]) {
    assert_eq!(
        expected.as_str().unwrap(),
        hex::encode(actual),
        "{name}: era4.json has the left value, the code gives the right one"
    );
}

fn vector_header(v: &Value, stream: StreamType) -> BlockHeader {
    let parents = v["parent_hashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(hash)
        .collect();
    let mut header = BlockHeader::new(
        parents,
        v["block_number"].as_u64().unwrap(),
        stream,
        v["difficulty"].as_u64().unwrap(),
        u128_of(&v["base_fee_per_gas"]),
    );
    header.timestamp = v["timestamp"].as_u64().unwrap();
    header.nonce = v["nonce"].as_u64().unwrap();
    header.coinbase = address(&v["coinbase"]);
    header.state_root = hash(&v["state_root"]);
    header.hash_version = v["hash_version"].as_u64().unwrap() as u8;
    header.miner_key_hash = hash(&v["miner_key_hash"]);
    header.cumulative_work = u128_of(&v["cumulative_work"]);
    header
}

/// ENC-2: the stream byte in every hash.
#[test]
fn vectors_stream_bytes() {
    let v = vectors();
    for (name, stream) in [
        ("A", StreamType::StreamA),
        ("B", StreamType::StreamB),
        ("C", StreamType::StreamC),
    ] {
        assert_eq!(
            u64::from(stream.to_bytes()[0]),
            v["stream_bytes"][name].as_u64().unwrap()
        );
    }
}

/// ENC-4: the Merkle tree over transaction and witness hashes.
#[test]
fn vectors_merkle_roots() {
    for (i, case) in vectors()["merkle_roots"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let leaves: Vec<Hash> = case["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(hash)
            .collect();
        let root = irondag::pow::calculate_transactions_root(&leaves);
        expect(&format!("merkle_roots[{i}]"), &case["root"], &root.0);
    }
}

/// ENC-5, POW-1, POW-2, POW-3, HDR-4, HDR-5: the proof-of-work preimage and the hashes
/// of one header.
#[test]
fn vectors_header_pow_and_hashes() {
    let v = vectors();
    let h = &v["header"];
    let commitment = irondag::pow::transactions_commitment(&[]);
    expect(
        "header.transactions_commitment",
        &h["transactions_commitment"],
        &commitment.0,
    );

    let a = vector_header(h, StreamType::StreamA);
    let (preimage, nonce_offset) = irondag::pow::pow_preimage(&a, &commitment);
    expect("header.pow_preimage", &h["pow_preimage"], &preimage);
    assert_eq!(nonce_offset as u64, h["nonce_offset"].as_u64().unwrap());
    assert_eq!(
        &preimage[nonce_offset..nonce_offset + 8],
        &a.nonce.to_le_bytes(),
        "the nonce sits at the offset"
    );
    expect(
        "header.stream_a_hash",
        &h["stream_a_hash"],
        &irondag::pow::hash_blake3(&a, &commitment).0,
    );
    expect(
        "header.signing_hash",
        &h["signing_hash"],
        &a.calculate_signing_hash().0,
    );
    expect(
        "header.header_hash",
        &h["header_hash"],
        &a.calculate_header_hash().0,
    );
    // A Stream A block's hash is its proof-of-work hash.
    assert_eq!(
        Block::new(a.clone(), vec![]).hash,
        irondag::pow::hash_blake3(&a, &commitment)
    );
    // HDR-4: below Fork 6 the miner signs the signing hash with context
    // IronDAG-block-v1; from it on (hash_version 0x03), the block hash with
    // IronDAG-block-v2.
    let (purpose, message) = Block::new(a.clone(), vec![]).miner_signed_message();
    assert_eq!(purpose.context(), b"IronDAG-block-v1");
    expect("header.signing_hash", &h["signing_hash"], &message.0);
    let mut fork6 = a.clone();
    fork6.hash_version = irondag::consensus::forks::RULES_VERSION_FORK6;
    let (purpose, message) = Block::new(fork6.clone(), vec![]).miner_signed_message();
    assert_eq!(purpose.context(), b"IronDAG-block-v2");
    assert_eq!(message, irondag::pow::hash_blake3(&fork6, &commitment));

    let b = vector_header(h, StreamType::StreamB);
    expect(
        "header.stream_b_hash",
        &h["stream_b_hash"],
        &irondag::pow::hash_argon2d(&b, &commitment).0,
    );
}

/// TX-2, ENC-3: a transaction's witness hash and a block's transactions commitment.
#[test]
fn vectors_witness_and_commitment() {
    let v = vectors();
    let w = &v["witness"];
    let t = &w["tx"];
    let mut tx = Transaction::with_data(
        address(&t["from"]),
        address(&t["to"]),
        u128_of(&t["value"]),
        u128_of(&t["fee"]),
        t["nonce"].as_u64().unwrap(),
        bytes(&t["data"]),
        t["gas_limit"].as_u64().unwrap(),
    )
    .with_chain_id(t["chain_id"].as_u64().unwrap());
    tx.signature = bytes(&w["classical_signature"]);
    tx.public_key = bytes(&w["classical_public_key"]);
    assert_eq!(
        w["pq_account_type"].as_u64().unwrap(),
        4,
        "the vector uses ML-DSA-87"
    );
    tx.pq_signature = Some(PqSignature::new(
        PqAccountType::MlDsa87,
        bytes(&w["signature"]),
        bytes(&w["public_key"]),
    ));
    expect("witness.tx_hash", &w["tx_hash"], &tx.hash.0);
    expect(
        "witness.witness_hash",
        &w["witness_hash"],
        &tx.witness_hash().0,
    );
    let commitment = irondag::pow::transactions_commitment(std::slice::from_ref(&tx));
    expect(
        "witness.transactions_commitment",
        &w["transactions_commitment"],
        &commitment.0,
    );
}

/// SIG-5: account addresses, from a public key and from an ML-DSA-87 seed.
#[test]
fn vectors_pq_addresses() {
    for (i, case) in vectors()["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let account_type = match case["account_type"].as_str().unwrap() {
            "ML-DSA-87" => PqAccountType::MlDsa87,
            "ML-DSA-65" => PqAccountType::Dilithium3,
            "SLH-DSA-SHA2-192s" => PqAccountType::SphincsPlus,
            "SQIsign-III" => PqAccountType::SqiSign3,
            other => panic!("unknown account type {other}"),
        };
        let derived = match case.get("seed") {
            Some(seed) => {
                assert_eq!(account_type, PqAccountType::MlDsa87);
                PqAccount::from_ml_dsa_87_seed(&bytes(seed).try_into().unwrap()).address()
            }
            None => {
                PqSignature::new(account_type, vec![], bytes(&case["public_key"])).signer_address()
            }
        };
        expect(&format!("addresses[{i}]"), &case["address"], &derived.0);
    }
}

/// GEN-2, GEN-3: the genesis commitment of the era-4 testnet, which has no
/// allocations. The genesis block hash itself is checked in `node::genesis_tests`.
#[test]
fn vectors_genesis_commitment() {
    let v = vectors();
    let g = &v["genesis"];
    let digest = GenesisConfig::allocations_digest(&[]).unwrap();
    expect(
        "genesis.allocations_digest_of_none",
        &g["allocations_digest_of_none"],
        &digest.0,
    );
    let root = GenesisConfig::genesis_commitment(
        v["era"].as_u64().unwrap() as u32,
        v["chain_id"].as_u64().unwrap(),
        digest,
    );
    expect("genesis.state_root", &g["state_root"], &root.0);
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn spec() -> String {
    std::fs::read_to_string(crate_dir().join("../SPEC.md")).unwrap()
}

/// Every `fn` name in the crate's Rust sources and tests.
fn test_names() -> std::collections::HashSet<String> {
    fn walk(dir: &Path, out: &mut std::collections::HashSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for line in text.lines() {
                    let line = line.trim_start();
                    let rest = line
                        .strip_prefix("async fn ")
                        .or_else(|| line.strip_prefix("fn "));
                    if let Some(rest) = rest {
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        out.insert(name);
                    }
                }
            }
        }
    }
    let mut names = std::collections::HashSet::new();
    walk(&crate_dir().join("src"), &mut names);
    walk(&crate_dir().join("tests"), &mut names);
    names
}

/// Every rule in SPEC.md has a unique ID and names at least one test, and every test
/// it names exists. A rule is a line `- **ID.** ... *Test:* `name`, `name`.`
#[test]
fn spec_rules_name_existing_tests() {
    let spec = spec();
    let names = test_names();
    let mut ids = std::collections::HashSet::new();
    let mut rules = 0;
    for line in spec.lines() {
        let Some(rest) = line.strip_prefix("- **") else {
            continue;
        };
        let Some((id, _)) = rest.split_once(".**") else {
            continue;
        };
        if !id.contains('-')
            || !id
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
        {
            continue;
        }
        rules += 1;
        assert!(ids.insert(id.to_string()), "{id} appears twice in SPEC.md");
        let (_, tests) = line
            .split_once("*Test:*")
            .unwrap_or_else(|| panic!("{id} names no test"));
        let cited: Vec<&str> = tests.split('`').skip(1).step_by(2).collect();
        assert!(!cited.is_empty(), "{id} names no test");
        for name in cited {
            assert!(
                names.contains(name),
                "{id} names `{name}`, which is not a function in the crate"
            );
        }
    }
    assert!(rules >= 50, "SPEC.md lists only {rules} rules");
}

/// The code each rule in SPEC.md points at (`*Code:* ... *Test:*`) exists: a `.rs` path
/// is a file under `src`, and any other name is a word in the sources.
#[test]
fn spec_rules_name_existing_code() {
    fn walk(dir: &Path, words: &mut std::collections::HashSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, words);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                words.extend(
                    text.split(|c: char| !c.is_alphanumeric() && c != '_')
                        .map(str::to_string),
                );
            }
        }
    }
    let src = crate_dir().join("src");
    let mut words = std::collections::HashSet::new();
    walk(&src, &mut words);

    let mut missing = Vec::new();
    for line in spec().lines().filter(|l| l.starts_with("- **")) {
        let Some((_, rest)) = line.split_once("*Code:*") else {
            continue;
        };
        let code = rest.split("*Test:*").next().unwrap();
        for name in code.split('`').skip(1).step_by(2) {
            let found = if name.ends_with(".rs") {
                src.join(name).is_file()
            } else {
                name.split("::").all(|part| words.contains(part))
            };
            if !found {
                let id = line.trim_start_matches("- **").split(".**").next().unwrap();
                missing.push(format!("{id} names `{name}`"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "not in the crate's sources: {}",
        missing.join(", ")
    );
}

/// SPEC.md states the era and chain ID the code runs (VER-1).
#[test]
fn spec_states_the_era_the_code_runs() {
    let spec = spec();
    assert!(spec.contains(&format!("`NETWORK_ERA` = {}", irondag::types::NETWORK_ERA)));
    assert!(spec.contains(&format!("chain ID {}", irondag::types::DEFAULT_CHAIN_ID)));
    let pin = vectors()["genesis"]["block_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        spec.contains(&format!("0x{pin}")),
        "SPEC.md states the genesis hash"
    );
}
