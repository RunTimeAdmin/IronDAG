//! Send a scripted mix of era-4 transactions to a node and report what each one did.
//!
//! Usage:
//!   tx_scenario --rpc-url <url> --seed-file <path> [--scheme ml-dsa-87|ml-dsa-65]
//!               [--api-key-file <path>] [--report <path>]
//!
//! The seed file holds the funding account's 32-byte ML-DSA seed as 64 hex characters.
//! Two more accounts (one ML-DSA-65, one ML-DSA-87) are derived from it, so a rerun
//! reuses them. The node's API key, if it has one, is read from --api-key-file (a
//! file holding only the key), so it stays off the command line.
//!
//! Every transaction is signed by the node's own Transaction and PqAccount code, sent
//! with irondag_sendRawTransaction and followed to its receipt. The report lists, per
//! transaction, the block, gas, fee charged, fees burned (from /metrics), balance
//! changes and contract storage, then the transactions the node must refuse, each with
//! the node's answer and a check that nothing changed.

use irondag::blockchain::Transaction;
use irondag::pqc::PqAccount;
use irondag::types::Address;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

const IDAG: u128 = 1_000_000_000_000_000_000;
const ZERO: Address = Address([0u8; 20]);

/// A contract whose every call adds 1 to storage slot 0. Init code copies the
/// 10-byte runtime (PUSH1 1, PUSH1 0, SLOAD, ADD, PUSH1 0, SSTORE, STOP) and returns it.
const COUNTER_INIT: &str = "600a600c600039600a6000f3600160005401600055 00";

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("tx_scenario: {}", e);
        std::process::exit(1);
    }
}

struct Node {
    client: reqwest::Client,
    url: String,
    key: Option<String>,
}

impl Node {
    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut req = self
            .client
            .post(&self.url)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
        if let Some(key) = &self.key {
            req = req.header("X-API-Key", key);
        }
        let body: Value = req
            .send()
            .await
            .map_err(|e| format!("{}: {}", method, e))?
            .json()
            .await
            .map_err(|e| format!("{}: {}", method, e))?;
        match body.get("error") {
            Some(err) => Err(err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_string()),
            None => Ok(body.get("result").cloned().unwrap_or(Value::Null)),
        }
    }

    async fn balance(&self, addr: Address) -> Result<u128, String> {
        quantity(
            &self
                .call("eth_getBalance", json!([hex_addr(addr), "latest"]))
                .await?,
        )
    }

    async fn nonce(&self, addr: Address) -> Result<u64, String> {
        let n = self
            .call("eth_getTransactionCount", json!([hex_addr(addr), "latest"]))
            .await?;
        Ok(quantity(&n)? as u64)
    }

    async fn slot0(&self, contract: &str) -> Result<u128, String> {
        quantity(
            &self
                .call("eth_getStorageAt", json!([contract, "0x0", "latest"]))
                .await?,
        )
    }

    /// Total fees burned, from the Prometheus counter on GET /metrics. The counter is
    /// a float, so totals above 2^53 base units lose their last digits.
    async fn burned(&self) -> Option<f64> {
        let mut req = self
            .client
            .get(format!("{}/metrics", self.url.trim_end_matches('/')));
        if let Some(key) = &self.key {
            req = req.header("X-API-Key", key);
        }
        let text = req.send().await.ok()?.text().await.ok()?;
        text.lines()
            .find(|l| l.contains("total_fees_burned ") && !l.starts_with('#'))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse().ok())
    }

    async fn send(&self, tx: &Transaction) -> Result<String, String> {
        let tx = serde_json::to_value(tx).map_err(|e| e.to_string())?;
        let result = self.call("irondag_sendRawTransaction", json!([tx])).await?;
        result
            .get("hash")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("no hash in {}", result))
    }

    async fn receipt(&self, hash: &str) -> Result<Value, String> {
        let start = Instant::now();
        loop {
            let r = self
                .call("eth_getTransactionReceipt", json!([hash]))
                .await?;
            if !r.is_null() {
                return Ok(r);
            }
            if start.elapsed() > Duration::from_secs(300) {
                return Err(format!("{} not in a block after 300 s", hash));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

fn quantity(v: &Value) -> Result<u128, String> {
    match v {
        Value::String(s) if s.starts_with("0x") => {
            let digits = s.trim_start_matches("0x");
            if digits.is_empty() {
                return Ok(0);
            }
            u128::from_str_radix(digits, 16).map_err(|e| format!("{}: {}", s, e))
        }
        Value::String(s) => s.parse().map_err(|e| format!("{}: {}", s, e)),
        Value::Number(n) => n
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| format!("not a quantity: {}", n)),
        other => Err(format!("not a quantity: {}", other)),
    }
}

fn hex_addr(a: Address) -> String {
    format!("0x{}", hex::encode(a.0))
}

fn short(a: Address) -> String {
    let h = hex::encode(a.0);
    format!("0x{}…{}", &h[..6], &h[36..])
}

fn idag(v: i128) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let v = v.unsigned_abs();
    format!("{}{}.{:06}", sign, v / IDAG, (v % IDAG) / 1_000_000_000_000)
}

/// Lowest gas a plain transfer may declare: 21,000 plus the signature surcharge
/// (ML-DSA-87 adds 6,000).
fn transfer_gas(acct: &PqAccount) -> u64 {
    if acct.public_key().len() == 2592 {
        27_000
    } else {
        21_000
    }
}

fn derived(seed: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"tx_scenario");
    h.update(seed);
    h.update(label);
    h.finalize().into()
}

struct Run {
    node: Node,
    chain_id: u64,
    gas_price: u128,
    out: String,
}

impl Run {
    fn build(
        &self,
        acct: &PqAccount,
        to: Address,
        value: u128,
        nonce: u64,
        data: Vec<u8>,
        gas_limit: u64,
    ) -> Result<Transaction, String> {
        let fee = self.gas_price * gas_limit as u128;
        Transaction::with_data(acct.address(), to, value, fee, nonce, data, gas_limit)
            .with_chain_id(self.chain_id)
            .sign_pq(acct)
    }

    /// Send one transaction, wait for its block and report what it changed.
    #[allow(clippy::too_many_arguments)]
    async fn step(
        &mut self,
        what: &str,
        acct: &PqAccount,
        to: Address,
        value: u128,
        data: Vec<u8>,
        gas_limit: u64,
        contract: Option<&str>,
    ) -> Result<Value, String> {
        let from = acct.address();
        let nonce = self.node.nonce(from).await?;
        let (from_before, to_before) =
            (self.node.balance(from).await?, self.node.balance(to).await?);
        let burned_before = self.node.burned().await;
        let slot_before = match contract {
            Some(c) => Some(self.node.slot0(c).await?),
            None => None,
        };
        let tx = self.build(acct, to, value, nonce, data, gas_limit)?;
        let hash = self
            .node
            .send(&tx)
            .await
            .map_err(|e| format!("{}: {}", what, e))?;
        let receipt = self.node.receipt(&hash).await?;
        let (from_after, to_after) = (self.node.balance(from).await?, self.node.balance(to).await?);
        let burned_after = self.node.burned().await;

        let gas_used = quantity(receipt.get("gasUsed").unwrap_or(&Value::Null)).unwrap_or(0);
        let price = quantity(receipt.get("effectiveGasPrice").unwrap_or(&Value::Null)).unwrap_or(0);
        let block = quantity(receipt.get("blockNumber").unwrap_or(&Value::Null)).unwrap_or(0);
        let status = receipt.get("status").and_then(Value::as_str).unwrap_or("?");
        let _ = writeln!(self.out, "### {}\n", what);
        let _ = writeln!(
            self.out,
            "- Tx `{}` from {} (nonce {}) to {}, value {} IDAG, gas limit {}, fee offered {} IDAG",
            hash,
            short(from),
            nonce,
            short(to),
            idag(value as i128),
            gas_limit,
            idag(tx.fee as i128)
        );
        let _ = writeln!(
            self.out,
            "- In block {}, status {}, gas used {}, effective gas price {} wei, charged {} IDAG",
            block,
            status,
            gas_used,
            price,
            idag((gas_used * price) as i128)
        );
        let _ = writeln!(
            self.out,
            "- Sender balance {} IDAG ({}), recipient balance {} IDAG ({})",
            idag(from_after as i128),
            idag(from_after as i128 - from_before as i128),
            idag(to_after as i128),
            idag(to_after as i128 - to_before as i128)
        );
        if let (Some(b0), Some(b1)) = (burned_before, burned_after) {
            let _ = writeln!(
                self.out,
                "- Fees burned on the chain grew by {:.0} wei over this step",
                b1 - b0
            );
        }
        if let Some(addr) = receipt.get("contractAddress").and_then(Value::as_str) {
            let _ = writeln!(self.out, "- Created contract `{}`", addr);
        }
        if let (Some(c), Some(before)) = (contract, slot_before) {
            let after = self.node.slot0(c).await?;
            let _ = writeln!(
                self.out,
                "- Contract storage slot 0: {} -> {}",
                before, after
            );
        }
        let _ = writeln!(self.out);
        println!("{}: block {}, gas {}", what, block, gas_used);
        Ok(receipt)
    }

    /// Send a transaction the node must refuse and check nothing changed.
    async fn refused(
        &mut self,
        what: &str,
        acct: &PqAccount,
        tx: Transaction,
    ) -> Result<(), String> {
        let from = acct.address();
        let (balance, nonce) = (self.node.balance(from).await?, self.node.nonce(from).await?);
        let answer = match self.node.send(&tx).await {
            Ok(hash) => format!("ACCEPTED as {} (expected a refusal)", hash),
            Err(e) => format!("refused: {}", e),
        };
        tokio::time::sleep(Duration::from_secs(2)).await;
        let unchanged =
            self.node.balance(from).await? == balance && self.node.nonce(from).await? == nonce;
        let _ = writeln!(
            self.out,
            "| {} | {} | {} |",
            what,
            answer.replace('|', "/"),
            if unchanged { "yes" } else { "NO" }
        );
        println!("{}: {}", what, answer);
        Ok(())
    }

    async fn chain_summary(
        &mut self,
        title: &str,
        accounts: &[(&str, Address)],
    ) -> Result<(), String> {
        let height = quantity(&self.node.call("eth_blockNumber", json!([])).await?)?;
        let block = self
            .node
            .call(
                "eth_getBlockByNumber",
                json!([format!("0x{:x}", height), false]),
            )
            .await?;
        let dag = self
            .node
            .call("irondag_getDagStats", json!([]))
            .await
            .unwrap_or(Value::Null);
        let _ = writeln!(self.out, "## {}\n", title);
        let _ = writeln!(
            self.out,
            "- Height {}, state root `{}`",
            height,
            block
                .get("stateRoot")
                .and_then(Value::as_str)
                .unwrap_or("?")
        );
        let _ = writeln!(
            self.out,
            "- DAG: {} blue, {} red blocks",
            dag.get("blue_blocks").unwrap_or(&Value::Null),
            dag.get("red_blocks").unwrap_or(&Value::Null)
        );
        if let Some(b) = self.node.burned().await {
            let _ = writeln!(self.out, "- Fees burned since genesis: {:.0} wei", b);
        }
        for (name, addr) in accounts {
            let _ = writeln!(
                self.out,
                "- {} {}: {} IDAG, nonce {}",
                name,
                short(*addr),
                idag(self.node.balance(*addr).await? as i128),
                self.node.nonce(*addr).await?
            );
        }
        let _ = writeln!(self.out);
        Ok(())
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let url = flag("--rpc-url").ok_or("--rpc-url is required")?;
    let seed_file = flag("--seed-file").ok_or("--seed-file is required")?;
    let scheme = flag("--scheme").unwrap_or_else(|| "ml-dsa-87".to_string());
    let report = flag("--report");
    let key = match flag("--api-key-file") {
        Some(path) => Some(
            std::fs::read_to_string(&path)
                .map_err(|e| format!("{}: {}", path, e))?
                .trim()
                .to_string(),
        ),
        None => None,
    };

    let text = std::fs::read_to_string(&seed_file).map_err(|e| format!("{}: {}", seed_file, e))?;
    let seed: [u8; 32] = hex::decode(text.trim())
        .map_err(|_| "seed must be 64 hex characters")?
        .try_into()
        .map_err(|_| "seed must be 32 bytes")?;
    let funder = match scheme.as_str() {
        "ml-dsa-87" => PqAccount::from_ml_dsa_87_seed(&seed),
        "ml-dsa-65" => PqAccount::from_ml_dsa_seed(&seed),
        other => return Err(format!("unknown --scheme {}", other)),
    };
    let alice = PqAccount::from_ml_dsa_seed(&derived(&seed, b"A"));
    let bob = PqAccount::from_ml_dsa_87_seed(&derived(&seed, b"B"));

    let node = Node {
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?,
        url,
        key: key.filter(|k| !k.is_empty()),
    };
    let chain_id = quantity(&node.call("eth_chainId", json!([])).await?)? as u64;
    let gas_price = quantity(&node.call("eth_gasPrice", json!([])).await?)?;
    let mut run = Run {
        node,
        chain_id,
        gas_price,
        out: String::new(),
    };
    let accounts = [
        ("Funder", funder.address()),
        ("A (ML-DSA-65)", alice.address()),
        ("B (ML-DSA-87)", bob.address()),
    ];
    let _ = writeln!(
        run.out,
        "# Transaction scenario\n\nChain ID {}, gas price {} wei (eth_gasPrice), funder scheme {}.\n",
        chain_id, gas_price, scheme
    );
    run.chain_summary("Before", &accounts).await?;
    let _ = writeln!(run.out, "## Transactions\n");

    let (a, b) = (alice.address(), bob.address());
    run.step(
        "1. Funder pays A 5 IDAG",
        &funder,
        a,
        5 * IDAG,
        vec![],
        transfer_gas(&funder),
        None,
    )
    .await?;
    run.step(
        "2. Funder pays B 3 IDAG",
        &funder,
        b,
        3 * IDAG,
        vec![],
        transfer_gas(&funder),
        None,
    )
    .await?;
    run.step(
        "3. A (ML-DSA-65) pays B 1 IDAG",
        &alice,
        b,
        IDAG,
        vec![],
        21_000,
        None,
    )
    .await?;
    run.step(
        "4. B (ML-DSA-87) pays A 0.5 IDAG",
        &bob,
        a,
        IDAG / 2,
        vec![],
        27_000,
        None,
    )
    .await?;
    let init = hex::decode(COUNTER_INIT.replace(' ', "")).map_err(|e| e.to_string())?;
    let deploy = run
        .step(
            "5. Funder deploys a counter contract",
            &funder,
            ZERO,
            0,
            init,
            200_000,
            None,
        )
        .await?;
    let contract = deploy
        .get("contractAddress")
        .and_then(Value::as_str)
        .ok_or("the deploy made no contract")?
        .to_string();
    let counter: Address = Address(
        hex::decode(contract.trim_start_matches("0x"))
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "bad contract address")?,
    );
    run.step(
        "6. A calls the counter",
        &alice,
        counter,
        0,
        vec![1],
        100_000,
        Some(&contract),
    )
    .await?;
    run.step(
        "7. B calls the counter",
        &bob,
        counter,
        0,
        vec![1],
        100_000,
        Some(&contract),
    )
    .await?;
    run.step(
        "8. Funder sends 1 IDAG to the zero address (destroyed)",
        &funder,
        ZERO,
        IDAG,
        vec![],
        transfer_gas(&funder),
        None,
    )
    .await?;

    let _ = writeln!(
        run.out,
        "## Transactions the node must refuse\n\n| Attempt | Node's answer | Balance and nonce unchanged |\n|---|---|---|"
    );
    let n = run.node.nonce(a).await?;
    let gas_price = run.gas_price;
    let zero_fee = Transaction::with_data(a, b, 1, 0, n, vec![], 21_000)
        .with_chain_id(chain_id)
        .sign_pq(&alice)?;
    run.refused("Zero fee", &alice, zero_fee).await?;
    let wrong_chain = Transaction::with_data(a, b, 1, gas_price * 21_000, n, vec![], 21_000)
        .with_chain_id(chain_id + 1)
        .sign_pq(&alice)?;
    run.refused("Wrong chain ID", &alice, wrong_chain).await?;
    let future = run.build(&alice, b, 1, n + 1, vec![], 21_000)?;
    run.refused("Nonce one ahead", &alice, future).await?;
    let replay = run.build(&alice, b, IDAG, 0, vec![], 21_000)?;
    run.refused("Replay of A's first transfer (nonce 0)", &alice, replay)
        .await?;
    // One wei over A's whole balance, so it stays an overspend however much A holds.
    let too_much = run.build(&alice, b, run.node.balance(a).await? + 1, n, vec![], 21_000)?;
    run.refused("A sends more than its balance", &alice, too_much)
        .await?;
    let mut forged = run.build(&alice, b, 1, n, vec![], 21_000)?;
    forged.value = 2 * IDAG;
    forged.hash = forged.calculate_hash();
    run.refused("Value changed after signing", &alice, forged)
        .await?;
    let mut unsigned = run.build(&alice, b, 1, n, vec![], 21_000)?;
    unsigned.pq_signature = None;
    run.refused("No post-quantum signature", &alice, unsigned)
        .await?;
    let thief = run.build(&bob, b, 1, 0, vec![], 27_000)?;
    let mut stolen = run.build(&alice, b, IDAG, n, vec![], 21_000)?;
    stolen.pq_signature = thief.pq_signature;
    run.refused("A's transfer signed with B's key", &alice, stolen)
        .await?;
    let _ = writeln!(run.out);

    let mut all = accounts.to_vec();
    all.push(("Counter contract", counter));
    all.push(("Zero address", ZERO));
    run.chain_summary("After", &all).await?;

    match report {
        Some(path) => {
            std::fs::write(&path, &run.out).map_err(|e| format!("{}: {}", path, e))?;
            println!("report written to {}", path);
        }
        None => println!("\n{}", run.out),
    }
    Ok(())
}
