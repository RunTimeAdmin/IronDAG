//! Run Ethereum's GeneralStateTests (Shanghai results) through IronDAG's EVM
//! (roadmap 2.3).
//!
//! Each case runs through `EvmTransactionExecutor::execute_in_block`, the path a
//! block takes: SputnikVM with `Config::shanghai`, IronDAG's backend and its
//! precompiles 0x01 to 0x09. IronDAG transactions are not Ethereum transactions
//! (post-quantum signatures, its own fee split and signature gas), so this runner
//! does the Ethereum envelope itself: it buys the gas, refunds the unused part, pays
//! the coinbase its tip and bumps the nonce of a failed transaction. The state root
//! and logs hash after the case are then compared with the test's.
//!
//! Fixtures: the `Cancun/GeneralStateTests` folder of github.com/ethereum/legacytests
//! (MIT), filled for Berlin to Cancun. Only the Shanghai results are used.
//!
//! Run with:
//!   cargo run --release --example eth_state_tests -- <GeneralStateTests dir> [filter]
//!
//! Cases this runner cannot express in IronDAG are counted as skipped, by reason:
//! an expected-invalid transaction (validity is IronDAG's own transaction code, not
//! the EVM), an access list (IronDAG transactions carry none), a balance or value
//! above u128 (IronDAG balances are u128), a plain transfer to an address with no
//! code (IronDAG's native transfer path, not the EVM).

use irondag::blockchain::Transaction;
use irondag::evm::{BlockEnv, BlockState, EvmTransactionExecutor};
use irondag::types::Address;
use primitive_types::U256;
use serde_json::Value;
use sha3::{Digest, Keccak256};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const FORK: &str = "Shanghai";

// ---- state ----

#[derive(Clone, Default)]
struct Account {
    balance: u128,
    nonce: u64,
    code: Vec<u8>,
    storage: BTreeMap<[u8; 32], [u8; 32]>,
}

/// The block state the EVM reads and writes, kept in memory.
#[derive(Default)]
struct State(RefCell<BTreeMap<[u8; 20], Account>>);

impl State {
    fn with<R>(&self, a: Address, f: impl FnOnce(&mut Account) -> R) -> R {
        f(self.0.borrow_mut().entry(a.0).or_default())
    }
    fn get<R>(&self, a: Address, f: impl FnOnce(&Account) -> R) -> Option<R> {
        self.0.borrow().get(&a.0).map(f)
    }
}

impl BlockState for State {
    fn balance(&self, a: Address) -> u128 {
        self.get(a, |x| x.balance).unwrap_or(0)
    }
    fn nonce(&self, a: Address) -> u64 {
        self.get(a, |x| x.nonce).unwrap_or(0)
    }
    fn pending_code(&self, a: Address) -> Option<Vec<u8>> {
        self.get(a, |x| x.code.clone()).filter(|c| !c.is_empty())
    }
    fn pending_storage(&self, a: Address, key: &[u8; 32]) -> Option<[u8; 32]> {
        self.get(a, |x| x.storage.get(key).copied()).flatten()
    }
    fn set_balance(&self, a: Address, balance: u128) {
        self.with(a, |x| x.balance = balance)
    }
    fn set_nonce(&self, a: Address, nonce: u64) {
        self.with(a, |x| x.nonce = nonce)
    }
    fn set_code(&self, a: Address, code: Vec<u8>) {
        self.with(a, |x| x.code = code)
    }
    fn set_storage(&self, a: Address, key: [u8; 32], value: [u8; 32]) {
        self.with(a, |x| {
            if value == [0u8; 32] {
                x.storage.remove(&key);
            } else {
                x.storage.insert(key, value);
            }
        })
    }
    fn clear_storage(&self, a: Address) {
        self.with(a, |x| x.storage.clear())
    }
}

// ---- RLP and the Merkle Patricia trie ----

fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut out = rlp_header(0x80, b.len());
    out.extend_from_slice(b);
    out
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let len = items.iter().map(Vec::len).sum();
    let mut out = rlp_header(0xc0, len);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn rlp_header(offset: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        return vec![offset + len as u8];
    }
    let be = trim(&(len as u64).to_be_bytes()).to_vec();
    let mut out = vec![offset + 55 + be.len() as u8];
    out.extend(be);
    out
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

fn rlp_uint(v: u128) -> Vec<u8> {
    rlp_bytes(trim(&v.to_be_bytes()))
}

/// Hex-prefix encoding of a nibble path.
fn hex_prefix(nibbles: &[u8], leaf: bool) -> Vec<u8> {
    let flag = if leaf { 2 } else { 0 } + (nibbles.len() % 2) as u8;
    let mut out = Vec::with_capacity(nibbles.len() / 2 + 1);
    let rest = if nibbles.len() % 2 == 1 {
        out.push(flag << 4 | nibbles[0]);
        &nibbles[1..]
    } else {
        out.push(flag << 4);
        nibbles
    };
    out.extend(rest.chunks(2).map(|p| p[0] << 4 | p[1]));
    out
}

/// A child reference: the node itself when its RLP is under 32 bytes, else its hash.
fn node_ref(node: Vec<u8>) -> Vec<u8> {
    if node.len() < 32 {
        node
    } else {
        rlp_bytes(&keccak(&node))
    }
}

/// RLP of the trie node holding `items` (nibble keys of equal length, sorted),
/// from nibble `depth` on.
fn trie_node(items: &[(Vec<u8>, Vec<u8>)], depth: usize) -> Vec<u8> {
    if items.len() == 1 {
        let (key, value) = &items[0];
        return rlp_list(&[
            rlp_bytes(&hex_prefix(&key[depth..], true)),
            rlp_bytes(value),
        ]);
    }
    let first = &items[0].0;
    let last = &items[items.len() - 1].0;
    let common = (depth..first.len())
        .take_while(|&i| first[i] == last[i])
        .count();
    if common > 0 {
        let child = node_ref(trie_node(items, depth + common));
        return rlp_list(&[
            rlp_bytes(&hex_prefix(&first[depth..depth + common], false)),
            child,
        ]);
    }
    let mut branch = Vec::with_capacity(17);
    for nibble in 0..16u8 {
        let group: Vec<_> = items
            .iter()
            .filter(|(k, _)| k[depth] == nibble)
            .cloned()
            .collect();
        branch.push(if group.is_empty() {
            rlp_bytes(&[])
        } else {
            node_ref(trie_node(&group, depth + 1))
        });
    }
    branch.push(rlp_bytes(&[]));
    rlp_list(&branch)
}

/// Root of a secure trie: keys are hashed, values are already RLP-encoded.
fn trie_root(entries: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> [u8; 32] {
    let mut items: Vec<(Vec<u8>, Vec<u8>)> = entries
        .into_iter()
        .map(|(k, v)| {
            let nibbles = keccak(&k).iter().flat_map(|b| [b >> 4, b & 0x0f]).collect();
            (nibbles, v)
        })
        .collect();
    if items.is_empty() {
        return keccak(&rlp_bytes(&[]));
    }
    items.sort();
    keccak(&trie_node(&items, 0))
}

fn state_root(state: &State) -> [u8; 32] {
    let accounts = state.0.borrow();
    trie_root(accounts.iter().filter_map(|(address, a)| {
        // IronDAG has no empty-account existence: an account with no balance,
        // nonce, code or storage does not exist (as EIP-161 deletes it).
        if a.balance == 0 && a.nonce == 0 && a.code.is_empty() && a.storage.is_empty() {
            return None;
        }
        let storage_root = trie_root(
            a.storage
                .iter()
                .map(|(k, v)| (k.to_vec(), rlp_bytes(trim(v)))),
        );
        let account = rlp_list(&[
            rlp_uint(a.nonce as u128),
            rlp_uint(a.balance),
            rlp_bytes(&storage_root),
            rlp_bytes(&keccak(&a.code)),
        ]);
        Some((address.to_vec(), account))
    }))
}

fn logs_hash(logs: &[irondag::evm::EvmLog]) -> [u8; 32] {
    let encoded: Vec<Vec<u8>> = logs
        .iter()
        .map(|log| {
            let topics: Vec<Vec<u8>> = log.topics.iter().map(|t| rlp_bytes(t)).collect();
            rlp_list(&[
                rlp_bytes(&log.address.0),
                rlp_list(&topics),
                rlp_bytes(&log.data),
            ])
        })
        .collect();
    keccak(&rlp_list(&encoded))
}

// ---- fixture parsing ----

fn hex_bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or("");
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 == 1 {
        hex::decode(format!("0{s}")).unwrap_or_default()
    } else {
        hex::decode(s).unwrap_or_default()
    }
}

fn u256(v: &Value) -> U256 {
    let s = v.as_str().unwrap_or("0");
    match s.strip_prefix("0x") {
        Some("") => U256::zero(),
        Some(h) => U256::from_str_radix(h, 16).unwrap_or(U256::MAX),
        None => U256::from_dec_str(s).unwrap_or(U256::MAX),
    }
}

fn to_u128(v: U256) -> Option<u128> {
    (v <= U256::from(u128::MAX)).then(|| v.as_u128())
}

fn to_u64(v: U256) -> Option<u64> {
    (v <= U256::from(u64::MAX)).then(|| v.as_u64())
}

fn address(v: &Value) -> Option<Address> {
    let b = hex_bytes(v);
    (b.len() == 20).then(|| Address(b.try_into().unwrap()))
}

fn word(v: &Value) -> [u8; 32] {
    let mut out = [0u8; 32];
    u256(v).to_big_endian(&mut out);
    out
}

// ---- running a case ----

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Outcome {
    Pass,
    Fail,
    SkipInvalidTx,
    SkipAccessList,
    SkipAboveU128,
    SkipNativeTransfer,
    SkipIronDagRefused,
}

struct Case<'a> {
    test: &'a Value,
    post: &'a Value,
}

fn run_case(case: &Case) -> Result<Outcome, String> {
    let (test, post) = (case.test, case.post);
    if post.get("expectException").is_some() {
        return Ok(Outcome::SkipInvalidTx);
    }
    let tx = &test["transaction"];
    let env = &test["env"];
    let idx = &post["indexes"];
    let (di, gi, vi) = (
        idx["data"].as_u64().unwrap_or(0) as usize,
        idx["gas"].as_u64().unwrap_or(0) as usize,
        idx["value"].as_u64().unwrap_or(0) as usize,
    );
    if tx["accessLists"]
        .get(di)
        .and_then(Value::as_array)
        .is_some_and(|l| !l.is_empty())
    {
        return Ok(Outcome::SkipAccessList);
    }

    // Pre-state.
    let state = State::default();
    for (addr, account) in test["pre"].as_object().ok_or("no pre")? {
        let a = address(&Value::String(addr.clone())).ok_or("bad address")?;
        let Some(balance) = to_u128(u256(&account["balance"])) else {
            return Ok(Outcome::SkipAboveU128);
        };
        let nonce = to_u64(u256(&account["nonce"])).ok_or("nonce above u64")?;
        state.with(a, |x| {
            x.balance = balance;
            x.nonce = nonce;
            x.code = hex_bytes(&account["code"]);
        });
        if let Some(storage) = account["storage"].as_object() {
            for (k, v) in storage {
                state.set_storage(a, word(&Value::String(k.clone())), word(v));
            }
        }
    }

    // The transaction.
    let sender = address(&tx["sender"]).ok_or("no sender")?;
    let to = match tx["to"].as_str() {
        Some("") | None => None,
        Some(_) => Some(address(&tx["to"]).ok_or("bad to")?),
    };
    let data = hex_bytes(&tx["data"][di]);
    let gas_limit = to_u64(u256(&tx["gasLimit"][gi])).ok_or("gas above u64")?;
    let Some(value) = to_u128(u256(&tx["value"][vi])) else {
        return Ok(Outcome::SkipAboveU128);
    };
    let base_fee = to_u128(u256(&env["currentBaseFee"])).unwrap_or(0);
    let (price, max_fee, max_priority) = if tx.get("maxFeePerGas").is_some() {
        let (Some(max_fee), Some(tip)) = (
            to_u128(u256(&tx["maxFeePerGas"])),
            to_u128(u256(&tx["maxPriorityFeePerGas"])),
        ) else {
            return Ok(Outcome::SkipAboveU128);
        };
        (max_fee.min(base_fee + tip), Some(max_fee), Some(tip))
    } else {
        let Some(p) = to_u128(u256(&tx["gasPrice"])) else {
            return Ok(Outcome::SkipAboveU128);
        };
        (p, None, None)
    };
    let to_has_code = to.is_some_and(|t| state.pending_code(t).is_some());
    let to_precompile = to.is_some_and(|t| t.0[..19] == [0u8; 19] && (1..=9).contains(&t.0[19]));
    if to.is_some() && !to_has_code && !to_precompile {
        return Ok(Outcome::SkipNativeTransfer);
    }

    let mut itx = Transaction::new(sender, to.unwrap_or(Address([0u8; 20])), value, 0, 0);
    itx.data = data;
    itx.gas_limit = gas_limit;
    itx.max_fee_per_gas = max_fee;
    itx.max_priority_fee_per_gas = max_priority;
    itx.fee = u128::from(gas_limit).saturating_mul(max_fee.unwrap_or(price));
    itx.chain_id = Some(1);
    itx.nonce = state.nonce(sender);

    let number = to_u64(u256(&env["currentNumber"])).unwrap_or(0);
    let block_hashes: Vec<(u64, [u8; 32])> = (number.saturating_sub(256)..number)
        .rev()
        .map(|n| (n, keccak(n.to_string().as_bytes())))
        .collect();
    let block = BlockEnv {
        number,
        timestamp: to_u64(u256(&env["currentTimestamp"])).unwrap_or(0),
        coinbase: address(&env["currentCoinbase"]).ok_or("no coinbase")?,
        base_fee_per_gas: base_fee,
        prevrandao: word(&env["currentRandom"]),
        block_hashes: Arc::new(block_hashes),
    };

    // Ethereum envelope: buy the gas.
    let upfront = u128::from(gas_limit) * price;
    state.set_balance(
        sender,
        state
            .balance(sender)
            .checked_sub(upfront)
            .ok_or("sender cannot pay")?,
    );

    let executor = EvmTransactionExecutor::new();
    let result = match executor.execute_in_block(&itx, &block, &state) {
        Ok(result) => result,
        Err(e) if e.contains("No contract code") => return Ok(Outcome::SkipIronDagRefused),
        Err(e) => return Err(format!("execute_in_block: {e}")),
    };
    if !result.success {
        // A failed transaction writes nothing, but still spends its nonce.
        state.set_nonce(sender, state.nonce(sender) + 1);
    }
    let used = u128::from(result.gas_used.min(gas_limit));
    state.set_balance(
        sender,
        state.balance(sender) + (u128::from(gas_limit) - used) * price,
    );
    let coinbase = block.coinbase;
    state.set_balance(
        coinbase,
        state.balance(coinbase) + used * (price - base_fee.min(price)),
    );

    let root_ok = state_root(&state) == hex_bytes(&post["hash"])[..];
    let logs_ok = logs_hash(&result.logs) == hex_bytes(&post["logs"])[..];
    Ok(if root_ok && logs_ok {
        Outcome::Pass
    } else {
        Outcome::Fail
    })
}

fn json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            json_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().expect("usage: eth_state_tests <dir> [filter]"));
    let filter = args.next().unwrap_or_default();
    let mut files = Vec::new();
    json_files(&dir, &mut files);
    files.sort();
    files.retain(|f| f.to_string_lossy().contains(&filter));

    let mut totals: BTreeMap<Outcome, usize> = BTreeMap::new();
    let mut by_folder: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    let mut errors: HashMap<String, usize> = HashMap::new();
    for file in &files {
        let folder = file
            .parent()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        for (name, test) in json.as_object().into_iter().flatten() {
            for (i, post) in test["post"][FORK]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_case(&Case { test, post })
                }));
                let outcome = match outcome {
                    Ok(Ok(o)) => o,
                    Ok(Err(e)) => {
                        *errors.entry(e).or_default() += 1;
                        Outcome::Fail
                    }
                    Err(_) => {
                        *errors.entry("panic".into()).or_default() += 1;
                        Outcome::Fail
                    }
                };
                *totals.entry(outcome).or_default() += 1;
                let entry = by_folder.entry(folder.clone()).or_default();
                match outcome {
                    Outcome::Pass => entry.0 += 1,
                    Outcome::Fail => {
                        entry.1 += 1;
                        failures.push(format!("{folder}/{name}[{i}]"));
                    }
                    _ => {}
                }
            }
        }
    }

    println!("{} files, fork {FORK}", files.len());
    for (outcome, n) in &totals {
        println!("{outcome:?}: {n}");
    }
    let run = totals.get(&Outcome::Pass).unwrap_or(&0) + totals.get(&Outcome::Fail).unwrap_or(&0);
    if run > 0 {
        println!(
            "pass rate of cases run: {:.1}%",
            100.0 * *totals.get(&Outcome::Pass).unwrap_or(&0) as f64 / run as f64
        );
    }
    println!("\nfolders with failures (pass / fail):");
    for (folder, (pass, fail)) in &by_folder {
        if *fail > 0 {
            println!("  {folder}: {pass} / {fail}");
        }
    }
    if !errors.is_empty() {
        println!("\nrunner errors:");
        for (e, n) in &errors {
            println!("  {n} x {e}");
        }
    }
    if let Ok(path) = std::env::var("STATE_TEST_FAILURES") {
        let _ = std::fs::write(path, failures.join("\n"));
    }
}
