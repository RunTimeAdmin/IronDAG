//! D0b: genesis allocations must prove a post-quantum key, load strictly, and be
//! committed by the genesis block.

use irondag::pqc::PqAccount;
use irondag::types::{GenesisAllocation, GenesisConfig};

const CHAIN: u64 = irondag::types::DEFAULT_CHAIN_ID;
const IDAG: u128 = 1_000_000_000_000_000_000;

fn account(byte: u8) -> PqAccount {
    PqAccount::from_ml_dsa_seed(&[byte; 32])
}

#[test]
fn signed_allocation_proves_its_pq_key() {
    for owner in [account(1), PqAccount::from_ml_dsa_87_seed(&[1u8; 32])] {
        let allocation = GenesisAllocation::signed(&owner, 1_000 * IDAG, CHAIN).unwrap();
        assert!(allocation.verify_pq_ownership(CHAIN).is_ok());
        // Bound to the chain it was signed for.
        assert!(allocation.verify_pq_ownership(CHAIN + 1).is_err());
    }
}

#[test]
fn tampered_or_classical_allocations_are_refused() {
    let signed = GenesisAllocation::signed(&account(1), 1_000 * IDAG, CHAIN).unwrap();

    let mut more = signed.clone();
    more.balance += 1;
    assert!(
        more.verify_pq_ownership(CHAIN).is_err(),
        "balance changed after signing"
    );

    // The same key and signature claimed for a different address.
    let mut moved = signed.clone();
    moved.address = format!("0x{}", hex::encode(account(2).address()));
    assert!(
        moved.verify_pq_ownership(CHAIN).is_err(),
        "key does not derive address"
    );

    // The old default: the address of the well-known private key 1, with no PQ key.
    let classical = GenesisAllocation {
        address: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".to_string(),
        balance: 1_000 * IDAG,
        public_key: String::new(),
        signature: String::new(),
    };
    assert!(classical.verify_pq_ownership(CHAIN).is_err());
}

#[test]
fn default_genesis_has_no_allocations() {
    assert!(GenesisConfig::default().allocations.is_empty());
}

#[test]
fn genesis_file_loads_strictly_in_json_and_toml() {
    let dir = tempfile::tempdir().unwrap();
    let allocation = GenesisAllocation::signed(&account(3), 2_000_000 * IDAG, CHAIN).unwrap();

    // JSON with the balance as a string (too large for a JSON number) and extra fields.
    let json_path = dir.path().join("genesis.json");
    let json = serde_json::json!({
        "chain_id": CHAIN,
        "timestamp": 0,
        "allocations": [{
            "address": allocation.address,
            "balance": allocation.balance.to_string(),
            "public_key": allocation.public_key,
            "signature": allocation.signature,
            "_comment": "ignored"
        }]
    });
    std::fs::write(&json_path, json.to_string()).unwrap();
    let loaded = GenesisConfig::load(&json_path).unwrap();
    assert_eq!(loaded.allocations, vec![allocation.clone()]);
    assert!(loaded.allocations[0].verify_pq_ownership(CHAIN).is_ok());

    // The same file as TOML.
    let toml_path = dir.path().join("genesis.toml");
    let toml = format!(
        "chain_id = {}\ntimestamp = 0\n\n[[allocations]]\naddress = \"{}\"\nbalance = \"{}\"\npublic_key = \"{}\"\nsignature = \"{}\"\n",
        CHAIN, allocation.address, allocation.balance, allocation.public_key, allocation.signature
    );
    std::fs::write(&toml_path, toml).unwrap();
    assert_eq!(
        GenesisConfig::load(&toml_path).unwrap().allocations,
        vec![allocation]
    );

    // A broken or missing file is an error, never a silent fallback to defaults.
    let broken = dir.path().join("broken.json");
    std::fs::write(&broken, "{ not json").unwrap();
    assert!(GenesisConfig::load(&broken).is_err());
    assert!(GenesisConfig::load(&dir.path().join("missing.json")).is_err());
}

#[test]
fn allocations_digest_commits_to_every_balance() {
    let a = GenesisAllocation::signed(&account(1), 10 * IDAG, CHAIN).unwrap();
    let b = GenesisAllocation::signed(&account(2), 20 * IDAG, CHAIN).unwrap();
    let digest = GenesisConfig::allocations_digest(&[a.clone(), b.clone()]).unwrap();
    // Order does not matter.
    assert_eq!(
        GenesisConfig::allocations_digest(&[b.clone(), a.clone()]).unwrap(),
        digest
    );
    // Any change in who gets what does.
    let mut richer = a.clone();
    richer.balance += 1;
    assert_ne!(
        GenesisConfig::allocations_digest(&[richer, b.clone()]).unwrap(),
        digest
    );
    assert_ne!(GenesisConfig::allocations_digest(&[a]).unwrap(), digest);
    assert_ne!(GenesisConfig::allocations_digest(&[]).unwrap(), digest);
}
