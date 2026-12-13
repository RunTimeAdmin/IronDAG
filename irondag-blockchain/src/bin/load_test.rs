//! Load test for an era-4 node. Sends signed post-quantum transfers through one
//! node's RPC at a ramp of set rates, and measures how many the chain mines and how
//! long each one takes.
//!
//! Usage:
//!   load_test --rpc-url <url> --seed-file <path> [--api-key-file <path>]
//!             [--scheme ml-dsa-87|ml-dsa-65] [--senders 2048]
//!             [--rates 25,50,100,150] [--phase-secs 60] [--drain-secs 180]
//!             [--report <path>]
//!
//! The seed file holds the funder's 32-byte seed in hex, as for tx_scenario. Each run
//! derives fresh sending accounts from it and the run's start time, and funds them
//! along a doubling tree: the funder pays sender 0, then in round r every funded
//! sender j pays sender j + 2^r, so 2048 senders take 11 rounds.
//!
//! The RPC accepts only a sender's next nonce, so each sender has one transaction in
//! flight, and a run reaches at most about senders / inclusion time. A sender is free
//! again once its nonce has moved; nonces are polled every 2 s in batches. That
//! counts a transaction in any block of the DAG, not only on the main chain.
//!
//! A high-rate run needs the node's limits raised: --rpc-tx-submit-limit for the
//! sends, and --rpc-rate-limit and --rpc-burst-size for everything, since each item
//! of a poll batch counts as one request.

use irondag::blockchain::Transaction;
use irondag::pqc::PqAccount;
use irondag::types::Address;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

const IDAG: u128 = 1_000_000_000_000_000_000;
/// Where every load transfer goes.
const SINK: Address = Address([0x5e; 20]);
const VALUE: u128 = 1;
/// The node's RPC_MAX_BATCH_SIZE.
const BATCH: usize = 100;
const MAX_SENDS_IN_FLIGHT: usize = 64;
/// How often the senders waiting on a transaction have their nonces read. At 150 TPS
/// about 2,500 wait, and the node allows at most 100,000 requests a minute per IP.
const POLL: Duration = Duration::from_secs(2);
/// How long a funding transfer is retried while the node refuses its nonce or
/// its sender's balance.
const FUNDING_RETRY: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("load_test: {}", e);
        std::process::exit(1);
    }
}

#[derive(Clone)]
struct Node {
    client: reqwest::Client,
    url: String,
    key: Option<String>,
}

impl Node {
    async fn post(&self, body: Value) -> Result<Value, String> {
        let mut req = self.client.post(&self.url).json(&body);
        if let Some(key) = &self.key {
            req = req.header("X-API-Key", key);
        }
        req.send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = self
            .post(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .await
            .map_err(|e| format!("{}: {}", method, e))?;
        result_of(&body)
    }

    async fn send(&self, tx: &Transaction) -> Result<(), String> {
        let tx = serde_json::to_value(tx).map_err(|e| e.to_string())?;
        self.call("irondag_sendRawTransaction", json!([tx]))
            .await
            .map(|_| ())
    }

    /// Send a funding transfer, retrying while the node refuses its nonce or its
    /// sender's balance. A payment the tool saw mined can be undone for a few
    /// seconds when the best tip moves to another branch. Until it is back, the
    /// node refuses the sender's next transfer: for its nonce if the undone
    /// payment was one the sender made, for its balance if it was the one that
    /// funded the sender.
    async fn send_funding(&self, tx: &Transaction) -> Result<(), String> {
        let deadline = Instant::now() + FUNDING_RETRY;
        loop {
            match self.send(tx).await {
                Err(e)
                    if (e.starts_with("Invalid nonce")
                        || e.starts_with("Insufficient balance"))
                        && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                other => return other,
            }
        }
    }

    async fn balance(&self, addr: Address) -> Result<u128, String> {
        quantity(
            &self
                .call("eth_getBalance", json!([hex_addr(addr), "latest"]))
                .await?,
        )
    }

    async fn height(&self) -> Result<u64, String> {
        Ok(quantity(&self.call("eth_blockNumber", json!([])).await?)? as u64)
    }

    /// Latest nonces of `addrs`, asked in batches.
    async fn nonces(&self, addrs: &[Address]) -> Result<Vec<u64>, String> {
        let mut out = Vec::with_capacity(addrs.len());
        for chunk in addrs.chunks(BATCH) {
            let body: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    json!({"jsonrpc": "2.0", "id": i, "method": "eth_getTransactionCount",
                           "params": [hex_addr(*a), "latest"]})
                })
                .collect();
            let reply = self
                .post(Value::Array(body))
                .await
                .map_err(|e| format!("nonce batch: {}", e))?;
            let replies = reply
                .as_array()
                .ok_or_else(|| format!("nonce batch: {}", reply))?;
            let mut by_id = vec![None; chunk.len()];
            for r in replies {
                let id = r
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("nonce batch: reply without id")? as usize;
                if id < by_id.len() {
                    by_id[id] = Some(quantity(&result_of(r)?)? as u64);
                }
            }
            for n in by_id {
                out.push(n.ok_or("nonce batch: missing reply")?);
            }
        }
        Ok(out)
    }

    /// Wait until every `addrs[i]` has nonce at least `targets[i]`.
    async fn wait_nonces(
        &self,
        addrs: &[Address],
        targets: &[u64],
        limit: Duration,
    ) -> Result<(), String> {
        let start = Instant::now();
        loop {
            let nonces = self.nonces(addrs).await?;
            let behind = nonces.iter().zip(targets).filter(|(n, t)| n < t).count();
            if behind == 0 {
                return Ok(());
            }
            if start.elapsed() > limit {
                return Err(format!(
                    "{} of {} funding transfers not mined after {} s",
                    behind,
                    addrs.len(),
                    limit.as_secs()
                ));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

fn result_of(body: &Value) -> Result<Value, String> {
    match body.get("error") {
        Some(err) => Err(err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error")
            .to_string()),
        None => Ok(body.get("result").cloned().unwrap_or(Value::Null)),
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

fn idag(v: u128) -> String {
    format!("{}.{:06}", v / IDAG, (v % IDAG) / 1_000_000_000_000)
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

fn new_account(scheme: &str, seed: &[u8; 32]) -> Result<PqAccount, String> {
    match scheme {
        "ml-dsa-87" => Ok(PqAccount::from_ml_dsa_87_seed(seed)),
        "ml-dsa-65" => Ok(PqAccount::from_ml_dsa_seed(seed)),
        other => Err(format!("unknown --scheme {}", other)),
    }
}

/// Seed of sender `index` in run `run_id`.
fn sender_seed(seed: &[u8; 32], run_id: u64, index: usize) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"load_test");
    h.update(seed);
    h.update(run_id.to_le_bytes());
    h.update((index as u64).to_le_bytes());
    h.finalize().into()
}

/// What sender `k`, funded before round `from`, must receive: its own `need` plus
/// what it pays on in later rounds and the fees for those payments.
fn tree_cost(k: usize, from: u32, n: usize, need: u128, fee: u128) -> u128 {
    let mut total = need;
    let mut r = from;
    while (1usize << r) < n {
        let to = k + (1usize << r);
        if to < n {
            total += fee + tree_cost(to, r + 1, n, need, fee);
        }
        r += 1;
    }
    total
}

/// Shared state of the load phase.
#[derive(Default)]
struct Load {
    /// Senders whose last transaction is mined.
    idle: VecDeque<usize>,
    /// Senders with a transaction in flight, and when it was sent.
    out: HashMap<usize, Instant>,
    nonce: Vec<u64>,
    accepted: u64,
    refused: BTreeMap<String, u64>,
    /// Seconds into the load phase at which each mined transaction was seen.
    mined_at: Vec<f64>,
    /// Seconds from send to seen mined.
    latency: Vec<f64>,
}

struct Phase {
    rate: f64,
    start: f64,
    end: f64,
    offered: u64,
    no_sender: u64,
    accepted: u64,
    refused: u64,
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let num = |name: &str, default: u64| -> Result<u64, String> {
        flag(name).map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("{} must be a number", name))
        })
    };
    let url = flag("--rpc-url").ok_or("--rpc-url is required")?;
    let seed_file = flag("--seed-file").ok_or("--seed-file is required")?;
    let scheme = flag("--scheme").unwrap_or_else(|| "ml-dsa-87".to_string());
    let senders = num("--senders", 2048)? as usize;
    let phase_secs = num("--phase-secs", 60)?;
    let drain_secs = num("--drain-secs", 180)?;
    let rates: Vec<f64> = flag("--rates")
        .unwrap_or_else(|| "25,50,100,150".to_string())
        .split(',')
        .map(|r| r.trim().parse::<f64>())
        .collect::<Result<_, _>>()
        .map_err(|_| "--rates must be numbers separated by commas")?;
    if senders == 0 || rates.is_empty() || rates.iter().any(|r| *r <= 0.0) {
        return Err("--senders and every rate must be above zero".to_string());
    }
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
    let funder = new_account(&scheme, &seed)?;
    let run_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let accounts: Arc<Vec<PqAccount>> = Arc::new(
        (0..senders)
            .map(|i| new_account(&scheme, &sender_seed(&seed, run_id, i)))
            .collect::<Result<_, _>>()?,
    );
    let addrs: Vec<Address> = accounts.iter().map(PqAccount::address).collect();

    let node = Node {
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?,
        url,
        key: key.filter(|k| !k.is_empty()),
    };
    let chain_id = quantity(&node.call("eth_chainId", json!([])).await?)? as u64;
    // Twice the quoted price, so a rising base fee does not strand the run.
    let gas_price = 2 * quantity(&node.call("eth_gasPrice", json!([])).await?)?;
    let gas = transfer_gas(&accounts[0]);
    let fee = gas_price * gas as u128;
    let build = move |acct: &PqAccount, to: Address, value: u128, nonce: u64| {
        let gas = transfer_gas(acct);
        Transaction::with_data(
            acct.address(),
            to,
            value,
            gas_price * gas as u128,
            nonce,
            vec![],
            gas,
        )
        .with_chain_id(chain_id)
        .sign_pq(acct)
    };

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Load test\n\nRun {}, chain ID {}, {} senders ({}), fee {} wei per transfer ({} gas at twice eth_gasPrice).\nRates {:?} TPS, {} s each, then up to {} s to drain.\n",
        run_id, chain_id, senders, scheme, fee, gas, rates, phase_secs, drain_secs
    );

    // Funding. Each sender may send its share of all slots, plus two spare.
    let slots: f64 = rates.iter().map(|r| r * phase_secs as f64).sum();
    let per_sender = (slots / senders as f64).ceil() as u128 + 2;
    let need = per_sender * (fee + VALUE);
    let total = tree_cost(0, 0, senders, need, fee);
    let funder_fee = gas_price * transfer_gas(&funder) as u128;
    let funder_balance = node.balance(funder.address()).await?;
    if funder_balance < total + funder_fee {
        return Err(format!(
            "funder holds {} IDAG, the run needs {} IDAG",
            idag(funder_balance),
            idag(total + funder_fee)
        ));
    }
    let funding = Instant::now();
    let funder_nonce = node.nonces(&[funder.address()]).await?[0];
    node.send(&build(&funder, addrs[0], total, funder_nonce)?)
        .await
        .map_err(|e| format!("funding sender 0: {}", e))?;
    node.wait_nonces(
        &[funder.address()],
        &[funder_nonce + 1],
        Duration::from_secs(300),
    )
    .await?;
    let mut nonce = vec![0u64; senders];
    let mut r = 0u32;
    while (1usize << r) < senders {
        let step = 1usize << r;
        let pairs: Vec<(usize, usize)> = (0..step)
            .filter(|j| j + step < senders)
            .map(|j| (j, j + step))
            .collect();
        for chunk in pairs.chunks(MAX_SENDS_IN_FLIGHT) {
            let mut sends = JoinSet::new();
            for &(from, to) in chunk {
                let tx = build(
                    &accounts[from],
                    addrs[to],
                    tree_cost(to, r + 1, senders, need, fee),
                    nonce[from],
                )?;
                let node = node.clone();
                sends.spawn(async move { node.send_funding(&tx).await });
            }
            while let Some(sent) = sends.join_next().await {
                sent.map_err(|e| e.to_string())?
                    .map_err(|e| format!("funding round {}: {}", r, e))?;
            }
        }
        let payers: Vec<usize> = pairs.iter().map(|p| p.0).collect();
        for &p in &payers {
            nonce[p] += 1;
        }
        let payer_addrs: Vec<Address> = payers.iter().map(|&p| addrs[p]).collect();
        let targets: Vec<u64> = payers.iter().map(|&p| nonce[p]).collect();
        node.wait_nonces(&payer_addrs, &targets, Duration::from_secs(300))
            .await?;
        r += 1;
    }
    let _ = writeln!(
        out,
        "Funding: {} IDAG to sender 0, then {} rounds; {} s.\n",
        idag(total),
        r,
        funding.elapsed().as_secs()
    );
    println!("{}", out.trim_end());

    // Load.
    let height_start = node.height().await?;
    let state = Arc::new(Mutex::new(Load {
        idle: (0..senders).collect(),
        nonce,
        ..Load::default()
    }));
    let start = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let poller = {
        let (node, state, stop, addrs) = (node.clone(), state.clone(), stop.clone(), addrs.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(POLL).await;
                let waiting: Vec<usize> = state.lock().unwrap().out.keys().copied().collect();
                let wait_addrs: Vec<Address> = waiting.iter().map(|&k| addrs[k]).collect();
                // A failed poll is retried on the next tick.
                let Ok(nonces) = node.nonces(&wait_addrs).await else {
                    continue;
                };
                let now = Instant::now();
                let mut s = state.lock().unwrap();
                for (&k, n) in waiting.iter().zip(nonces) {
                    if n > s.nonce[k] {
                        if let Some(sent) = s.out.remove(&k) {
                            s.nonce[k] = n;
                            s.latency.push(now.duration_since(sent).as_secs_f64());
                            s.mined_at.push(now.duration_since(start).as_secs_f64());
                            s.idle.push_back(k);
                        }
                    }
                }
            }
        })
    };

    let mut phases = Vec::new();
    let mut sends: JoinSet<()> = JoinSet::new();
    for &rate in &rates {
        let p0 = Instant::now();
        let (accepted0, refused0) = {
            let s = state.lock().unwrap();
            (s.accepted, s.refused.values().sum::<u64>())
        };
        let mut phase = Phase {
            rate,
            start: p0.duration_since(start).as_secs_f64(),
            end: 0.0,
            offered: 0,
            no_sender: 0,
            accepted: 0,
            refused: 0,
        };
        while p0.elapsed() < Duration::from_secs(phase_secs) {
            let due = (rate * p0.elapsed().as_secs_f64()) as u64;
            while phase.offered + phase.no_sender < due {
                let picked = {
                    let mut s = state.lock().unwrap();
                    s.idle.pop_front().inspect(|&k| {
                        s.out.insert(k, Instant::now());
                    })
                };
                let Some(k) = picked else {
                    phase.no_sender += 1;
                    continue;
                };
                phase.offered += 1;
                while sends.len() >= MAX_SENDS_IN_FLIGHT {
                    let _ = sends.join_next().await;
                }
                let n = state.lock().unwrap().nonce[k];
                let (node, state, accounts) = (node.clone(), state.clone(), accounts.clone());
                sends.spawn(async move {
                    let sent = match build(&accounts[k], SINK, VALUE, n) {
                        Ok(tx) => node.send(&tx).await,
                        Err(e) => Err(e),
                    };
                    let mut s = state.lock().unwrap();
                    match sent {
                        Ok(()) => s.accepted += 1,
                        // shortcut: a refused sender sits out the rest of the run;
                        // retry it if refusals grow common.
                        Err(e) => {
                            s.out.remove(&k);
                            let reason: String = e.chars().take(90).collect();
                            *s.refused.entry(reason).or_default() += 1;
                        }
                    }
                });
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        while sends.join_next().await.is_some() {}
        let s = state.lock().unwrap();
        phase.end = start.elapsed().as_secs_f64();
        phase.accepted = s.accepted - accepted0;
        phase.refused = s.refused.values().sum::<u64>() - refused0;
        println!(
            "{} TPS: offered {}, accepted {}, refused {}, no free sender {}",
            rate, phase.offered, phase.accepted, phase.refused, phase.no_sender
        );
        phases.push(phase);
    }

    // Drain: wait for what is in flight, while it still moves.
    let load_end = start.elapsed().as_secs_f64();
    let drain = Instant::now();
    let mut last = (0usize, Instant::now());
    loop {
        let (waiting, mined) = {
            let s = state.lock().unwrap();
            (s.out.len(), s.mined_at.len())
        };
        if mined != last.0 {
            last = (mined, Instant::now());
        }
        if waiting == 0
            || drain.elapsed() > Duration::from_secs(drain_secs)
            || last.1.elapsed() > Duration::from_secs(60)
        {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let _ = poller.await;
    let height_end = node.height().await?;

    let mut s = state.lock().unwrap();
    let in_window = |a: f64, b: f64| s.mined_at.iter().filter(|t| **t >= a && **t < b).count();
    let _ = writeln!(
        out,
        "| Target TPS | Offered | Accepted | Refused | No free sender | Mined in phase | Mined TPS |\n|---|---|---|---|---|---|---|"
    );
    for p in &phases {
        let mined = in_window(p.start, p.end);
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {:.1} |",
            p.rate,
            p.offered,
            p.accepted,
            p.refused,
            p.no_sender,
            mined,
            mined as f64 / (p.end - p.start)
        );
    }
    let total_mined = s.mined_at.len();
    let after = total_mined - in_window(0.0, load_end);
    // Highest count of mined transactions seen in any 30 s window. `mined_at` is in
    // the order the poller saw them, so it is sorted.
    let peak = (0..total_mined)
        .map(|i| {
            let t = s.mined_at[i];
            s.mined_at.partition_point(|x| *x < t + 30.0) - i
        })
        .max()
        .unwrap_or(0);
    s.latency.sort_by(f64::total_cmp);
    let pct = |p: f64| {
        s.latency
            .get(((s.latency.len() as f64 * p) as usize).min(s.latency.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0.0)
    };
    let _ = writeln!(
        out,
        "\nMined in all: {} of {} accepted, {} of them after the last phase ({:.0} s of drain). Still in flight: {}.",
        total_mined,
        s.accepted,
        after,
        drain.elapsed().as_secs_f64(),
        s.out.len()
    );
    let _ = writeln!(
        out,
        "Peak: {} mined in 30 s ({:.1} TPS). Send to seen mined: median {:.1} s, 90th percentile {:.1} s, max {:.1} s (polled every 2 s).",
        peak,
        peak as f64 / 30.0,
        pct(0.5),
        pct(0.9),
        s.latency.last().copied().unwrap_or(0.0)
    );
    let _ = writeln!(
        out,
        "Heights {} to {} on the node sent to.",
        height_start, height_end
    );
    if !s.refused.is_empty() {
        let _ = writeln!(out, "\nRefusals (each retired its sender):");
        for (reason, count) in &s.refused {
            let _ = writeln!(out, "- {} x {}", count, reason);
        }
    }
    let tail = out
        .split_once("| Target TPS")
        .map(|(_, t)| format!("| Target TPS{}", t))
        .unwrap_or_default();
    println!("\n{}", tail.trim_end());
    if let Some(path) = report {
        std::fs::write(&path, &out).map_err(|e| format!("{}: {}", path, e))?;
        println!("report written to {}", path);
    }
    Ok(())
}
