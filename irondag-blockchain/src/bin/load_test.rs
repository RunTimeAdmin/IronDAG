//! Load test for an era-4 node. Sends signed post-quantum transfers through one
//! node's RPC at a ramp of set rates, and measures how many the chain mines and how
//! long each one takes.
//!
//! Usage:
//!   load_test --rpc-url <url> --seed-file <path> [--api-key-file <path>]
//!             [--scheme ml-dsa-87|ml-dsa-65] [--senders 2048]
//!             [--rates 25,50,100,150] [--phase-secs 60] [--drain-secs 180] [--poll-secs 2]
//!             [--report <path>]
//!
//! The seed file holds the funder's 32-byte seed in hex, as for tx_scenario. Each run
//! derives fresh sending accounts from it and the run's start time, and funds them
//! along a doubling tree: the funder pays sender 0, then in round r every funded
//! sender j pays sender j + 2^r, so 2048 senders take 11 rounds.
//!
//! The RPC accepts only a sender's next nonce, so each sender has one transaction in
//! flight, and a run reaches at most about senders / inclusion time. A sender is free
//! again once its nonce has moved; nonces are polled every 2 s in batches (--poll-secs). That
//! counts a transaction in any block of the DAG, not only on the main chain.
//!
//! A refused sender is parked, not retired: once the chain's nonce for it reaches the
//! nonce the tool holds (a tip that moved back has applied its last transfer again,
//! or a full pool has room), it is used again. A sender parked longer than 120 s is
//! retired.
//!
//! To hold blocks full, offer more than the chain mines for several minutes, for
//! example `--senders 8192 --rates 200 --phase-secs 600 --poll-secs 6`. The report
//! gives how full the blocks were, from the entry node's DAG counts before and after
//! the load.
//!
//! A high-rate run needs the node's limits raised: --rpc-tx-submit-limit for the
//! sends, and --rpc-rate-limit and --rpc-burst-size for everything, since each item
//! of a poll batch counts as one request. The node allows at most 100,000 requests a
//! minute (about 1,660 a second), and a poll that meets the limit fails whole, so
//! keep senders / poll seconds plus the send rate under that.

use irondag::blockchain::block::HASH_VERSION_BLAKE3;
use irondag::blockchain::{Transaction, MAX_BLOCK_SIZE};
use irondag::consensus::forks::RULES_VERSION_FORK7;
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
/// Nonce batches asked at once, so a poll of many senders stays near 2 s.
const POLL_BATCHES_IN_FLIGHT: usize = 8;
/// How long a refused sender may wait for the chain's nonce before it is retired.
const PARK_LIMIT: Duration = Duration::from_secs(120);
/// How long a funding transfer is retried while the node refuses its nonce, its
/// sender's balance, or the request rate.
const FUNDING_RETRY: Duration = Duration::from_secs(60);
/// How often one transfer is sent when the connection fails or the node times out.
const SEND_ATTEMPTS: usize = 3;
/// Starts the text of every HTTP failure, as opposed to an answer from the node.
const HTTP_FAILED: &str = "HTTP failed: ";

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
            .map_err(http_error)?
            .json()
            .await
            .map_err(http_error)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = self
            .post(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .await
            .map_err(|e| format!("{}: {}", method, e))?;
        result_of(&body)
    }

    /// Send a transfer. A failed connection or a node timeout leaves open whether
    /// the node took it, so the same transfer is sent again. The chain applies it
    /// once at most: each retry is the same transaction with the same nonce.
    async fn send(&self, tx: &Transaction) -> Result<(), String> {
        let tx = serde_json::to_value(tx).map_err(|e| e.to_string())?;
        let mut attempt = 1;
        loop {
            match self
                .call("irondag_sendRawTransaction", json!([tx.clone()]))
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if attempt > 1 && already_taken(&e) => return Ok(()),
                Err(e) if attempt < SEND_ATTEMPTS && outcome_unknown(&e) => {
                    eprintln!("sending a transfer again: {}", e);
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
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
                        || e.starts_with("Insufficient balance")
                        || e.to_lowercase().contains("rate limit"))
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

    /// Latest nonces of `addrs`, asked in batches, several batches at a time.
    async fn nonces(&self, addrs: &[Address]) -> Result<Vec<u64>, String> {
        let mut replies: Vec<Option<Vec<u64>>> = vec![None; addrs.len().div_ceil(BATCH)];
        let mut batches = JoinSet::new();
        for (i, chunk) in addrs.chunks(BATCH).enumerate() {
            while batches.len() >= POLL_BATCHES_IN_FLIGHT {
                if let Some(done) = batches.join_next().await {
                    let (j, nonces) = done.map_err(|e| e.to_string())?;
                    replies[j] = Some(nonces?);
                }
            }
            let (node, chunk) = (self.clone(), chunk.to_vec());
            batches.spawn(async move { (i, node.nonce_batch(&chunk).await) });
        }
        while let Some(done) = batches.join_next().await {
            let (j, nonces) = done.map_err(|e| e.to_string())?;
            replies[j] = Some(nonces?);
        }
        Ok(replies.into_iter().flatten().flatten().collect())
    }

    /// Latest nonces of at most `BATCH` addresses, in one batch request.
    async fn nonce_batch(&self, chunk: &[Address]) -> Result<Vec<u64>, String> {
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
        by_id
            .into_iter()
            .map(|n| n.ok_or_else(|| "nonce batch: missing reply".to_string()))
            .collect()
    }

    /// Blocks on the node's DAG, and transactions in them (`irondag_getDagStats`).
    async fn dag_counts(&self) -> Result<(u64, u64), String> {
        let stats = self.call("irondag_getDagStats", json!([])).await?;
        let field = |name: &str| {
            stats
                .get(name)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("irondag_getDagStats: no {}", name))
        };
        Ok((field("total_blocks")?, field("total_transactions")?))
    }

    /// Wait until every `addrs[i]` has nonce at least `targets[i]`.
    async fn wait_nonces(
        &self,
        addrs: &[Address],
        targets: &[u64],
        limit: Duration,
    ) -> Result<(), String> {
        let start = Instant::now();
        // About 1,000 nonces a second, under the node's limit of 100,000 a minute.
        let pause = Duration::from_secs_f64((addrs.len() as f64 / 1000.0).max(1.0));
        loop {
            // A refused poll (the node's rate limit) is retried until the deadline.
            let behind = match self.nonces(addrs).await {
                Ok(nonces) => nonces.iter().zip(targets).filter(|(n, t)| n < t).count(),
                Err(_) => addrs.len(),
            };
            if behind == 0 {
                return Ok(());
            }
            if start.elapsed() > limit {
                return Err(format!(
                    "{} of {} funding transfers not seen mined after {} s",
                    behind,
                    addrs.len(),
                    limit.as_secs()
                ));
            }
            tokio::time::sleep(pause).await;
        }
    }
}

/// An HTTP failure with its causes; reqwest's own text gives only the outermost.
fn http_error(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut text = format!("{}{}", HTTP_FAILED, e);
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        let _ = write!(text, ": {}", c);
        cause = c.source();
    }
    text
}

/// Whether a send failed without the node saying if it took the transfer.
fn outcome_unknown(e: &str) -> bool {
    e.contains(HTTP_FAILED) || e.starts_with("Request timed out")
}

/// Whether the node refused a repeated transfer because it holds the first copy or
/// has applied it.
fn already_taken(e: &str) -> bool {
    let applied = || {
        let (expected, got) = e
            .strip_prefix("Invalid nonce: expected ")?
            .split_once(", got ")?;
        Some(expected.parse::<u64>().ok()? > got.parse::<u64>().ok()?)
    };
    e.contains("duplicate transaction") || e.contains("nonce too low") || applied() == Some(true)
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

/// Bytes of `tx` that count toward `MAX_BLOCK_SIZE` on a node with this
/// `irondag_getNetworkHealth`: under Fork 7 the public key doesn't (LIM-1).
fn counted_bytes(tx: &Transaction, health: &Value) -> usize {
    let fork7 = health["forks"].as_array().is_some_and(|forks| {
        forks
            .iter()
            .any(|fork| fork["name"] == "fork7" && fork["active"] == true)
    });
    tx.limited_size(if fork7 {
        RULES_VERSION_FORK7
    } else {
        HASH_VERSION_BLAKE3
    })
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
    /// Refused senders, and when they were refused. Each waits for the chain's
    /// nonce to reach the tool's, then is used again.
    parked: HashMap<usize, Instant>,
    /// Senders parked longer than `PARK_LIMIT`.
    retired: u64,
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
    // How often the senders waiting on a transaction have their nonces read.
    let poll_secs = num("--poll-secs", 2)?;
    let rates: Vec<f64> = flag("--rates")
        .unwrap_or_else(|| "25,50,100,150".to_string())
        .split(',')
        .map(|r| r.trim().parse::<f64>())
        .collect::<Result<_, _>>()
        .map_err(|_| "--rates must be numbers separated by commas")?;
    if senders == 0 || poll_secs == 0 || rates.is_empty() || rates.iter().any(|r| *r <= 0.0) {
        return Err("--senders, --poll-secs and every rate must be above zero".to_string());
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
    let dag_start = (node.dag_counts().await?, Instant::now());
    let transfer = build(&accounts[0], SINK, VALUE, 0)?;
    let tx_bytes = bincode::serialized_size(&transfer).map_err(|e| e.to_string())?;
    // shortcut: a run that crosses the Fork 7 height is measured by the rule it began
    // under; read the rule per block if such a run is ever needed.
    let health = node.call("irondag_getNetworkHealth", json!([])).await?;
    let counted = counted_bytes(&transfer, &health);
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
                tokio::time::sleep(Duration::from_secs(poll_secs)).await;
                let waiting: Vec<usize> = {
                    let s = state.lock().unwrap();
                    s.out.keys().chain(s.parked.keys()).copied().collect()
                };
                let wait_addrs: Vec<Address> = waiting.iter().map(|&k| addrs[k]).collect();
                // A failed poll is retried on the next tick.
                let Ok(nonces) = node.nonces(&wait_addrs).await else {
                    continue;
                };
                let now = Instant::now();
                let mut s = state.lock().unwrap();
                for (&k, n) in waiting.iter().zip(nonces) {
                    if let Some(&sent) = s.out.get(&k) {
                        if n > s.nonce[k] {
                            s.out.remove(&k);
                            s.nonce[k] = n;
                            s.latency.push(now.duration_since(sent).as_secs_f64());
                            s.mined_at.push(now.duration_since(start).as_secs_f64());
                            s.idle.push_back(k);
                        }
                    } else if let Some(&parked) = s.parked.get(&k) {
                        if n >= s.nonce[k] {
                            s.parked.remove(&k);
                            s.nonce[k] = n;
                            s.idle.push_back(k);
                        } else if now.duration_since(parked) > PARK_LIMIT {
                            s.parked.remove(&k);
                            s.retired += 1;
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
                        Err(e) => {
                            s.out.remove(&k);
                            s.parked.insert(k, Instant::now());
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
    let dag_end = node.dag_counts().await?;
    let dag_secs = dag_start.1.elapsed().as_secs_f64();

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
        "Peak: {} mined in 30 s ({:.1} TPS). Send to seen mined: median {:.1} s, 90th percentile {:.1} s, max {:.1} s (polled every {} s).",
        peak,
        peak as f64 / 30.0,
        pct(0.5),
        pct(0.9),
        s.latency.last().copied().unwrap_or(0.0),
        poll_secs
    );
    let _ = writeln!(
        out,
        "Heights {} to {} on the node sent to.",
        height_start, height_end
    );
    let blocks = dag_end.0.saturating_sub(dag_start.0 .0);
    let in_blocks = dag_end.1.saturating_sub(dag_start.0 .1);
    let per_block = in_blocks as f64 / blocks.max(1) as f64;
    let _ = writeln!(
        out,
        "Blocks: {} added to the DAG of the node sent to in {:.0} s ({:.2} a second), holding {} transactions, {:.0} a block. A transfer is {} bytes, of which {} count toward the {} MiB block limit, so about {} fit: blocks averaged {:.0}% full.",
        blocks,
        dag_secs,
        blocks as f64 / dag_secs,
        in_blocks,
        per_block,
        tx_bytes,
        counted,
        MAX_BLOCK_SIZE / (1024 * 1024),
        MAX_BLOCK_SIZE / counted.max(1),
        100.0 * per_block * counted as f64 / MAX_BLOCK_SIZE as f64
    );
    let extra = in_blocks.saturating_sub(total_mined as u64);
    let _ = writeln!(
        out,
        "Transactions in blocks beyond the {} transfers mined: {} ({:.1}%), counting a transfer included in more than one parallel block and any other traffic.",
        total_mined,
        extra,
        100.0 * extra as f64 / in_blocks.max(1) as f64
    );
    if !s.refused.is_empty() {
        let _ = writeln!(
            out,
            "\nRefusals (each parked its sender until the chain's nonce reached the tool's; {} senders retired after {} s parked, {} still parked at the end):",
            s.retired,
            PARK_LIMIT.as_secs(),
            s.parked.len()
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unanswered_sends_are_repeated() {
        assert!(outcome_unknown(
            "irondag_sendRawTransaction: HTTP failed: error sending request"
        ));
        assert!(outcome_unknown("Request timed out after 15s"));
        assert!(!outcome_unknown("Invalid nonce: expected 1, got 0"));
        assert!(!outcome_unknown("Insufficient balance: have 0, need 1"));
    }

    #[test]
    fn public_keys_count_toward_a_full_block_until_fork7_is_active() {
        let acct = new_account("ml-dsa-87", &[7; 32]).unwrap();
        let tx = Transaction::with_data(acct.address(), SINK, VALUE, 1, 0, vec![], 27_000)
            .sign_pq(&acct)
            .unwrap();
        let full = bincode::serialized_size(&tx).unwrap() as usize;
        let forks = |fork7: bool| {
            json!({"forks": [
                {"name": "fork6", "height": 5, "active": true, "blocks_remaining": 0},
                {"name": "fork7", "height": 9, "active": fork7, "blocks_remaining": 0},
            ]})
        };
        assert_eq!(counted_bytes(&tx, &json!({"forks": []})), full);
        assert_eq!(counted_bytes(&tx, &forks(false)), full);
        assert_eq!(counted_bytes(&tx, &forks(true)), full - 2592);
    }

    #[test]
    fn a_repeat_counts_as_taken_only_if_the_first_copy_got_through() {
        assert!(already_taken(
            "Failed to add transaction: Validation error: duplicate transaction"
        ));
        assert!(already_taken("Invalid nonce: expected 1, got 0"));
        // The sender's earlier payment was undone: this transfer was not applied.
        assert!(!already_taken("Invalid nonce: expected 0, got 1"));
        assert!(!already_taken("Insufficient balance: have 0, need 1"));
    }
}
