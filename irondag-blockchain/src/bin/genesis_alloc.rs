//! Sign a genesis allocation with an ML-DSA key (design item D0b).
//!
//! Usage:
//!   genesis_alloc <balance-in-base-units> [--chain-id <N>] [--scheme ml-dsa-65|ml-dsa-87] < seed.hex
//!
//! Reads the account's 32-byte ML-DSA seed as 64 hex characters on stdin (so it never
//! appears in shell history or the process list) and prints one allocation entry, with
//! its public key and signature, as JSON for the "allocations" list of a genesis file.
//! `--scheme` must match the wallet key the seed belongs to: the same seed gives a
//! different address under each scheme. It defaults to ml-dsa-65, the scheme of
//! wallets made before ML-DSA-87 became the wallet default.

use irondag::pqc::{PqAccount, PqAccountType};
use irondag::types::{GenesisAllocation, DEFAULT_CHAIN_ID};
use std::io::Read;
use zeroize::Zeroize;

fn main() {
    if let Err(e) = run() {
        eprintln!("genesis_alloc: {}", e);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut balance: Option<u128> = None;
    let mut chain_id = DEFAULT_CHAIN_ID;
    let mut scheme = PqAccountType::Dilithium3;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain-id" => {
                let value = args.get(i + 1).ok_or("--chain-id needs a value")?;
                chain_id = value.parse().map_err(|_| "invalid --chain-id")?;
                i += 2;
            }
            "--scheme" => {
                scheme = match args.get(i + 1).map(String::as_str) {
                    Some("ml-dsa-65") => PqAccountType::Dilithium3,
                    Some("ml-dsa-87") => PqAccountType::MlDsa87,
                    _ => return Err("--scheme must be ml-dsa-65 or ml-dsa-87".to_string()),
                };
                i += 2;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: genesis_alloc <balance-in-base-units> [--chain-id <N>] [--scheme ml-dsa-65|ml-dsa-87] < seed.hex"
                );
                return Ok(());
            }
            value => {
                if balance.is_some() {
                    return Err(format!("unexpected argument '{}'", value));
                }
                balance = Some(value.parse().map_err(|_| "balance must be an integer")?);
                i += 1;
            }
        }
    }
    let balance = balance.ok_or("missing balance (base units, 1 IDAG = 10^18)")?;
    if balance == 0 {
        return Err("balance must be greater than 0".to_string());
    }

    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("reading seed from stdin: {}", e))?;
    let decoded = hex::decode(input.trim().trim_start_matches("0x"));
    input.zeroize();
    let mut seed_bytes = decoded.map_err(|_| "seed must be 64 hex characters")?;
    let seed: Result<[u8; 32], _> = seed_bytes.as_slice().try_into();
    seed_bytes.zeroize();
    let mut seed = seed.map_err(|_| "seed must be 32 bytes (64 hex characters)")?;
    let account = if scheme == PqAccountType::MlDsa87 {
        PqAccount::from_ml_dsa_87_seed(&seed)
    } else {
        PqAccount::from_ml_dsa_seed(&seed)
    };
    seed.zeroize();

    let allocation = GenesisAllocation::signed(&account, balance, chain_id)?;
    allocation.verify_pq_ownership(chain_id)?;
    let json = serde_json::json!({
        "address": allocation.address,
        "balance": allocation.balance.to_string(),
        "public_key": allocation.public_key,
        "signature": allocation.signature,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?
    );
    Ok(())
}
