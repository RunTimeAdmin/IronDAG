//! Rehearse Fork 5, or Fork 6, on a private chain with real nodes.
//!
//! Usage:
//!   fork5_rehearsal --new-node <path> --old-node <path> --dir <new folder>
//!                   [--height 300] [--after 300] [--fork6-height <number>]
//!
//! With `--fork6-height` it rehearses Fork 6 instead: every node knows Fork 5 at
//! `--height`, the outdated nodes run a release from before Fork 6, and the chain
//! splits at the Fork 6 height (`run_fork6`).
//!
//! Give the node programs by absolute path: each runs in a folder of its own.
//!
//! Starts two nodes that know the fork height and two from a release that does not,
//! all on this machine and on a chain ID of their own. A fifth node runs inside this
//! program: it mines Stream B and builds blocks by hand, because no mempool passes on
//! some of the transactions the fork is about. The run uses every rule of the fork on
//! both sides of the height, merges blocks that declare a wrong state root, stops
//! Stream B across the height, updates the outdated nodes with their data kept, and
//! restarts an updated node after the height. The result of each check goes to the
//! screen and to report.md in the folder, beside every node's data and log.
//!
//! It takes about an hour and keeps four CPU cores busy. Start it at low priority:
//! the nodes inherit that. Ports 56401 to 58441 on loopback must be free.

use irondag::blockchain::{signature_surcharge, Block, BlockHeader, Transaction};
use irondag::node::{Node, NodeConfig};
use irondag::pow;
use irondag::pqc::{PqAccount, SignaturePurpose};
use irondag::types::{Address, Hash, StreamType};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

type Res<T> = Result<T, String>;

const CHAIN_ID: u64 = 900_005;
const IDAG: u128 = 1_000_000_000_000_000_000;
/// Init code of a contract that writes GASPRICE to storage slot 0 on every call:
/// it copies the 5-byte runtime (GASPRICE, PUSH1 0, SSTORE, STOP) and returns it.
const GASPRICE_INIT: &str = "6005600c60003960056000f33a60005500";
/// Stream B stops this many numbers before the height and comes back this many
/// after it. Only Stream A moves the numbers then, at about one per 10 seconds, so
/// the stream is quiet far longer than the 300 seconds after which Fork 5 eases it.
const QUIET_BEFORE: u64 = 20;
const QUIET_AFTER: u64 = 60;
/// How long a wait for a transaction, or for a node to catch up, may take.
const SHORT: Duration = Duration::from_secs(900);
/// How long a wait for a block number may take.
const LONG: Duration = Duration::from_secs(5400);

/// A node in a process of its own, stopped when this is dropped.
struct Proc {
    name: &'static str,
    index: u16,
    dir: PathBuf,
    child: Option<Child>,
    client: reqwest::Client,
}

impl Proc {
    fn new(name: &'static str, index: u16, root: &Path) -> Self {
        Self {
            name,
            index,
            dir: root.join(name),
            child: None,
            client: reqwest::Client::new(),
        }
    }

    fn p2p(&self) -> u16 {
        p2p_port(self.index)
    }

    fn log_path(&self) -> PathBuf {
        self.dir.with_extension("log")
    }

    fn start(&mut self, program: &str, extra: &[String]) -> Res<()> {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path())
            .map_err(|e| format!("{}: {}", self.name, e))?;
        let errors = log.try_clone().map_err(|e| e.to_string())?;
        let port = self.p2p();
        // The node takes only a relative --data-dir.
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let mut child = Command::new(program)
            .current_dir(&self.dir)
            .args(["--port", &port.to_string()])
            .args(["--rpc-port", &(port + 1000).to_string()])
            .args(["--http-api-port", &(port + 2000).to_string()])
            .args(["--chain-id", &CHAIN_ID.to_string()])
            .args(["--data-dir", "data"])
            .args(["--single-stream", "--stream-b-workers", "1"])
            .args(["--rpc-no-auth", "--rpc-rate-limit", "100000"])
            .args(["--rpc-burst-size", "1000"])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(errors)
            .spawn()
            .map_err(|e| format!("{}: {}: {}", self.name, program, e))?;
        std::thread::sleep(Duration::from_secs(3));
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "{} stopped at once, see its log: {status}",
                self.name
            ));
        }
        self.child = Some(child);
        Ok(())
    }

    /// Stop the process at once, as a crash would. The database flushes every second
    /// or less, so the node loses at most its newest blocks.
    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    async fn call(&self, method: &str, params: Value) -> Res<Value> {
        let url = format!("http://127.0.0.1:{}", self.p2p() + 1000);
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let failed = |e: reqwest::Error| format!("{}: {}: {}", self.name, method, e);
        let body: Value = self
            .client
            .post(url)
            .timeout(Duration::from_secs(30))
            .json(&request)
            .send()
            .await
            .map_err(failed)?
            .json()
            .await
            .map_err(failed)?;
        match body.get("error").filter(|e| !e.is_null()) {
            Some(e) => Err(e["message"].as_str().unwrap_or("unknown error").to_string()),
            None => Ok(body["result"].clone()),
        }
    }

    async fn height(&self) -> Res<u64> {
        Ok(quantity(&self.call("eth_blockNumber", json!([])).await?)? as u64)
    }

    async fn balance(&self, of: Address) -> Res<u128> {
        quantity(
            &self
                .call("eth_getBalance", json!([hex_of(&of.0), "latest"]))
                .await?,
        )
    }

    async fn nonce(&self, of: Address) -> Res<u128> {
        let params = json!([hex_of(&of.0), "latest"]);
        quantity(&self.call("eth_getTransactionCount", params).await?)
    }

    async fn slot_0(&self, contract: Address) -> Res<u128> {
        let params = json!([hex_of(&contract.0), "0x0", "latest"]);
        quantity(&self.call("eth_getStorageAt", params).await?)
    }

    async fn has_block(&self, hash: &str) -> Res<bool> {
        let block = self.call("eth_getBlockByHash", json!([hash, false]));
        Ok(!block.await?.is_null())
    }

    async fn hash_at(&self, number: u64) -> Res<Option<String>> {
        let params = json!([format!("0x{number:x}"), false]);
        let block = self.call("eth_getBlockByNumber", params).await?;
        Ok(block["hash"].as_str().map(str::to_string))
    }

    async fn send(&self, tx: &Transaction) -> Res<()> {
        let tx = serde_json::to_value(tx).map_err(|e| e.to_string())?;
        self.call("irondag_sendRawTransaction", json!([tx])).await?;
        Ok(())
    }

    /// `irondag_getNetworkHealth`.
    async fn health(&self) -> Res<Value> {
        self.call("irondag_getNetworkHealth", json!([])).await
    }

    /// The receipt of a transaction, once it is five blocks deep.
    async fn receipt(&self, tx: &Transaction) -> Res<Receipt> {
        let what = format!("{} has a receipt for {}", self.name, tx.hash);
        wait_until(SHORT, &what, || async {
            Ok(self.receipt_now(tx).await?.is_some())
        })
        .await?;
        self.receipt_now(tx).await?.ok_or(what)
    }

    async fn receipt_now(&self, tx: &Transaction) -> Res<Option<Receipt>> {
        let hash = json!([hex_of(&tx.hash.0)]);
        let receipt = self.call("eth_getTransactionReceipt", hash).await?;
        if receipt.is_null() {
            return Ok(None);
        }
        let number = quantity(&receipt["blockNumber"])? as u64;
        if self.height().await? < number + 5 {
            return Ok(None);
        }
        Ok(Some(Receipt {
            number,
            success: receipt["status"] == "0x1",
            gas_used: quantity(&receipt["gasUsed"])?,
            price: quantity(&receipt["effectiveGasPrice"])?,
            contract: receipt["contractAddress"].as_str().map(str::to_string),
        }))
    }

    /// The contract's slot 0 and the balance and nonce of each account.
    async fn state(&self, accounts: &[Address], contract: Address) -> Res<Vec<u128>> {
        let mut state = vec![self.slot_0(contract).await?];
        for account in accounts {
            state.push(self.balance(*account).await?);
            state.push(self.nonce(*account).await?);
        }
        Ok(state)
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Receipt {
    number: u64,
    success: bool,
    gas_used: u128,
    price: u128,
    contract: Option<String>,
}

/// The node inside this program. It knows the fork height.
struct Inside {
    node: Node,
    miner: Address,
    key: PqAccount,
}

impl Inside {
    async fn height(&self) -> u64 {
        self.node.blockchain().read().await.latest_block_number()
    }

    async fn balance(&self, address: Address) -> u128 {
        self.node.blockchain().read().await.get_balance(address)
    }

    /// Mine a Stream A block with these transactions on the current tips. Every
    /// header field follows the rules, so only the transactions can make it invalid.
    async fn mine(&self, txs: &[Transaction]) -> Res<Block> {
        self.mine_on(None, txs, None).await
    }

    /// Mine a Stream A block on `parents`, or on the current tips. With
    /// `wrong_root`, the block pays that address and declares a wrong state root,
    /// so it needs no root from its selected parent. Given parents that can't take
    /// a block now, it gives up at once; the caller picks parents again.
    async fn mine_on(
        &self,
        parents: Option<&[Hash]>,
        txs: &[Transaction],
        wrong_root: Option<Address>,
    ) -> Res<Block> {
        let root = pow::transactions_commitment(txs);
        let start = Instant::now();
        while start.elapsed() < SHORT {
            let header = match parents {
                Some(parents) => self.header_on(parents.to_vec(), wrong_root.is_some()).await,
                None => self.header(wrong_root.is_some()).await,
            };
            let Some(mut header) = header else {
                if parents.is_some() {
                    return Err("no block can be built on those parents now".to_string());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            if let Some(coinbase) = wrong_root {
                header.coinbase = coinbase;
                header.state_root = Hash([0xee; 32]);
            }
            let template = header.clone();
            // A short round, so the block names recent tips (as the miner does).
            let found = tokio::task::spawn_blocking(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                pow::mine_stream_a_until(&template, &root, 0, deadline)
            })
            .await
            .map_err(|e| e.to_string())?;
            let Some((nonce, hash)) = found else { continue };
            header.nonce = nonce;
            let mut block = Block::new(header, txs.to_vec());
            block.hash = hash;
            // What the miner signs depends on the block's rules (HDR-4).
            let (purpose, message) = block.miner_signed_message();
            block.header.pq_signature = Some(self.key.sign(purpose, &message)?);
            return Ok(block);
        }
        Err("no block mined by hand in time".to_string())
    }

    /// The header the rules require of a block on the current tips. `None` while the
    /// node is moving to another tip.
    async fn header(&self, any_root: bool) -> Option<BlockHeader> {
        let parents = self.tips().await;
        self.header_on(parents, any_root).await
    }

    /// The parents a miner would name now.
    async fn tips(&self) -> Vec<Hash> {
        let chain = self.node.blockchain();
        let chain = chain.read().await;
        chain.mergeable_parents(&chain.ranked_tips(4))
    }

    /// The newest block on the applied tip's selected chain at least `back`
    /// numbers below the tip: a block a side branch can start from.
    async fn chain_block_back(&self, back: u64) -> Option<Hash> {
        let chain = self.node.blockchain();
        let chain = chain.read().await;
        let top = chain.latest_block_number().checked_sub(back)?;
        chain.applied_blocks().iter().rev().copied().find(|hash| {
            chain
                .get_block_by_hash(hash)
                .is_some_and(|b| b.header.block_number <= top)
                && chain.expected_state_root(&[*hash]).is_some()
        })
    }

    /// The header the rules require of a block on these parents. Its state root
    /// is known only while the selected parent is on the applied tip's selected
    /// chain; with `any_root` the header is made without it.
    async fn header_on(&self, parents: Vec<Hash>, any_root: bool) -> Option<BlockHeader> {
        let stream = StreamType::StreamA;
        let chain = self.node.blockchain();
        let chain = chain.read().await;
        if parents.is_empty() {
            return None;
        }
        let number = chain.expected_block_number(&parents)?;
        let difficulty = chain.expected_difficulty(&parents, stream)?;
        let base_fee = chain.expected_base_fee(&parents, stream)?;
        let mut header = BlockHeader::new(parents.clone(), number, stream, difficulty, base_fee);
        header.cumulative_work = chain.expected_cumulative_work(&parents, stream, difficulty)?;
        match chain.expected_state_root(&parents) {
            Some(root) => header.state_root = root,
            None if any_root => {}
            None => return None,
        }
        header.hash_version = chain.forks().rules_version(number);
        header.coinbase = self.miner;
        header.miner_key_hash = BlockHeader::miner_key_hash_for(self.key.public_key());
        header.timestamp = header.timestamp.max(chain.median_time_past(&parents)?);
        Some(header)
    }

    async fn add(&self, block: &Block) -> Res<()> {
        let chain = self.node.blockchain();
        let mut chain = chain.write().await;
        chain
            .add_block(block.clone())
            .await
            .map_err(|e| e.to_string())
    }

    async fn broadcast(&self, block: &Block) -> Res<()> {
        self.node
            .network_manager()
            .broadcast_block(block, true)
            .await
            .map_err(|e| e.to_string())
    }

    /// Mine a valid block with these transactions and send it to the peers.
    async fn publish(&self, txs: &[Transaction]) -> Res<Block> {
        let block = self.mine(txs).await?;
        self.add(&block).await?;
        self.broadcast(&block).await?;
        Ok(block)
    }

    /// Mine a block on `parents`, or on the current tips, that pays `coinbase` and
    /// declares a wrong state root, and send it to the peers. Every node stores it
    /// and never builds on it.
    async fn publish_wrong_root(
        &self,
        parents: Option<&[Hash]>,
        coinbase: Address,
        txs: &[Transaction],
    ) -> Res<Block> {
        let block = self.mine_on(parents, txs, Some(coinbase)).await?;
        self.add(&block).await?;
        self.broadcast(&block).await?;
        Ok(block)
    }

    /// Mine and send a block that merges `merged`, which no miner names because its
    /// wrong root showed on arrival. Wait first until the chain is two numbers past
    /// it, so that a chain tip and not `merged` is the new block's selected parent.
    async fn merge(&self, merged: &Block) -> Res<Block> {
        let past = number_of(merged) + 2;
        wait_until(LONG, "the chain two blocks past it", || async {
            Ok(self.height().await >= past)
        })
        .await?;
        // The tips can move to another branch while the block is mined: then pick
        // them again.
        let mut tries = 0;
        let block = loop {
            let mut parents = self.tips().await;
            parents.push(merged.hash);
            let parents = {
                let chain = self.node.blockchain();
                let chain = chain.read().await;
                chain.mergeable_parents(&parents)
            };
            if !parents.contains(&merged.hash) {
                return Err(format!(
                    "block {} can no longer be merged",
                    hex_of(&merged.hash.0)
                ));
            }
            match self.mine_on(Some(&parents), &[], None).await {
                Ok(block) => break block,
                Err(e) if tries == 5 => return Err(e),
                Err(_) => {
                    tries += 1;
                    pause().await;
                }
            }
        };
        self.add(&block).await?;
        self.broadcast(&block).await?;
        Ok(block)
    }

    /// Difficulty of the Stream B blocks, by number.
    async fn stream_b(&self) -> Vec<(u64, u64, String)> {
        let chain = self.node.blockchain();
        let chain = chain.read().await;
        let mut blocks: Vec<_> = chain
            .get_blocks()
            .into_iter()
            .filter(|b| b.header.stream_type == StreamType::StreamB)
            .map(|b| {
                let hash = hex_of(&b.hash.0);
                (b.header.block_number, b.header.difficulty, hash)
            })
            .collect();
        blocks.sort();
        blocks
    }
}

/// The checks so far.
struct Report {
    start: Instant,
    rows: Vec<(bool, String, String)>,
}

impl Report {
    fn note(&self, text: &str) {
        println!("[{:>5}s] {}", self.start.elapsed().as_secs(), text);
    }

    fn check(&mut self, what: &str, passed: bool, detail: impl Into<String>) {
        let detail = detail.into();
        let result = if passed { "PASS" } else { "FAIL" };
        self.note(&format!("{result} {what}: {detail}"));
        self.rows.push((passed, what.to_string(), detail));
    }

    fn failed(&self) -> usize {
        self.rows.iter().filter(|(passed, ..)| !passed).count()
    }

    fn markdown(&self, args: &Args, stopped: Option<&str>) -> String {
        let (title, heights) = match args.fork6 {
            Some(fork6) => (
                "# Fork 6 rehearsal\n\n",
                format!("Fork 5 at block {}, Fork 6 at block {fork6}", args.height),
            ),
            None => (
                "# Fork 5 rehearsal\n\n",
                format!("fork at block {}", args.height),
            ),
        };
        let mut out = String::from(title);
        let _ = writeln!(
            out,
            "Chain {}, {}, run for {} minutes. {} checks, {} failed.\n",
            CHAIN_ID,
            heights,
            self.start.elapsed().as_secs() / 60,
            self.rows.len(),
            self.failed()
        );
        if let Some(reason) = stopped {
            let _ = writeln!(out, "**The run stopped early:** {reason}\n");
        }
        out.push_str("| Result | Check | Detail |\n|---|---|---|\n");
        for (passed, what, detail) in &self.rows {
            let result = if *passed { "pass" } else { "**FAIL**" };
            let detail = detail.replace('|', "/").replace('\n', " ");
            let _ = writeln!(out, "| {result} | {what} | {detail} |");
        }
        out
    }
}

struct Args {
    new_node: String,
    old_node: String,
    dir: PathBuf,
    height: u64,
    after: u64,
    /// Rehearse Fork 6 at this height, with Fork 5 at `height`.
    fork6: Option<u64>,
}

fn parse_args() -> Res<Args> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        let at = args.iter().position(|a| a == name)?;
        args.get(at + 1).cloned()
    };
    let number = |name: &str, default: u64| match flag(name) {
        Some(text) => text.parse().map_err(|_| format!("bad {name}: {text}")),
        None => Ok(default),
    };
    let args = Args {
        new_node: flag("--new-node").ok_or("--new-node is required")?,
        old_node: flag("--old-node").ok_or("--old-node is required")?,
        dir: flag("--dir").ok_or("--dir is required")?.into(),
        height: number("--height", 300)?,
        after: number("--after", 300)?,
        fork6: flag("--fork6-height")
            .map(|text| {
                text.parse()
                    .map_err(|_| format!("bad --fork6-height: {text}"))
            })
            .transpose()?,
    };
    if let Some(fork6) = args.fork6 {
        if fork6 < args.height + 200 {
            return Err("--fork6-height must be at least 200 above --height".to_string());
        }
    }
    if args.height < 200 || args.after < 2 * QUIET_AFTER {
        return Err(format!(
            "--height must be at least 200 and --after at least {}",
            2 * QUIET_AFTER
        ));
    }
    Ok(args)
}

#[tokio::main]
async fn main() {
    let args = parse_args().unwrap_or_else(|e| {
        eprintln!("fork5_rehearsal: {e}");
        std::process::exit(2);
    });
    // Never an old run's data, and never anything else's.
    if let Err(e) = std::fs::create_dir(&args.dir) {
        eprintln!("fork5_rehearsal: {}: {}", args.dir.display(), e);
        std::process::exit(2);
    }
    let mut report = Report {
        start: Instant::now(),
        rows: Vec::new(),
    };
    let stopped = match args.fork6 {
        Some(fork6) => run_fork6(&args, &mut report, fork6).await.err(),
        None => run(&args, &mut report).await.err(),
    };
    if let Some(reason) = &stopped {
        report.note(&format!("STOPPED {reason}"));
    }
    let path = args.dir.join("report.md");
    if let Err(e) = std::fs::write(&path, report.markdown(&args, stopped.as_deref())) {
        eprintln!("{}: {}", path.display(), e);
    }
    report.note(&format!(
        "{} checks, {} failed; report in {}",
        report.rows.len(),
        report.failed(),
        path.display()
    ));
    std::process::exit(i32::from(stopped.is_some() || report.failed() > 0));
}

async fn run(args: &Args, report: &mut Report) -> Res<()> {
    let fork = args.height;
    let bank = PqAccount::new_ml_dsa_87();
    let alice = PqAccount::new_dilithium3();
    let dave = PqAccount::new_dilithium3();
    let carol = PqAccount::new_ml_dsa_87();
    let erin = PqAccount::new_ml_dsa_87();

    // --- Start ---------------------------------------------------------------
    let mut new_1 = Proc::new("new-1", 0, &args.dir);
    let mut new_2 = Proc::new("new-2", 1, &args.dir);
    let mut old_mining = Proc::new("old-mining", 2, &args.dir);
    let mut old_idle = Proc::new("old-idle", 3, &args.dir);
    let fork_flag = [
        "--fork5-height".to_string(),
        fork.to_string(),
        "--miner-address".to_string(),
        hex_of(&bank.address().0),
    ];
    let updated = |index: u16, peers: &[u16]| {
        let mut flags = fork_flag.to_vec();
        flags.extend(address_flags(p2p_port(index), peers));
        flags
    };
    // Peers pass on the address a node advertises. The outdated nodes advertise a
    // dead port, so neither finds the other and follows it past the fork.
    let outdated = |index: u16| {
        let mut flags = address_flags(p2p_port(index) + 5, &[0, 1]);
        flags.extend(["--miner-address".to_string(), hex_of(&[0x0d; 20])]);
        flags
    };
    let no_mining = |mut flags: Vec<String>| {
        flags.push("--no-mining".to_string());
        flags
    };
    new_1.start(&args.new_node, &updated(0, &[1]))?;
    new_2.start(&args.new_node, &updated(1, &[0]))?;
    old_mining.start(&args.old_node, &outdated(2))?;
    old_idle.start(&args.old_node, &no_mining(outdated(3)))?;

    let inside = Inside {
        node: Node::new(NodeConfig {
            port: p2p_port(4),
            rpc_port: p2p_port(4) + 1000,
            http_api_port: p2p_port(4) + 2000,
            miner_address: bank.address(),
            data_dir: args.dir.join("inside").display().to_string(),
            chain_id: CHAIN_ID,
            fork5_height: Some(fork),
            enable_mining: false,
            stream_b_workers: Some(1),
            bootstrap_peers: vec![loopback(p2p_port(0)), loopback(p2p_port(1))],
            advertise_addr: Some(loopback(p2p_port(4))),
            ..Default::default()
        })
        .await,
        miner: bank.address(),
        key: PqAccount::new_ml_dsa_87(),
    };
    inside.node.start().await?;
    for node in [&new_1, &new_2, &old_mining, &old_idle] {
        wait_until(SHORT, &format!("{} answers", node.name), || async {
            Ok(node.height().await.is_ok())
        })
        .await?;
    }
    let genesis = new_1.hash_at(0).await?;
    let mut same = genesis.is_some();
    for node in [&new_2, &old_mining, &old_idle] {
        same &= node.hash_at(0).await? == genesis;
    }
    report.check(
        "Old and new software start from the same genesis block",
        same,
        genesis.unwrap_or_default(),
    );
    inside
        .node
        .mining_manager()
        .start_mining_streams(false, true)
        .await;

    let health = new_1.health().await?;
    report.check(
        "An updated node shows the coming fork",
        health["forks"][0]["height"] == fork && health["forks"][0]["active"] == false,
        health["forks"].to_string(),
    );
    wait_until(
        SHORT,
        "new-1 counts two peers that are not ready",
        || async { Ok(new_1.health().await?["peers_not_ready"] == 2) },
    )
    .await?;
    report.check(
        "An updated node counts the peers that are not ready",
        true,
        "2 of 2 outdated peers",
    );

    // --- Below the height ----------------------------------------------------
    // This program builds the funding block on its own tips, so its own chain must
    // hold the funds too. Built on a chain that has not caught up, the block would
    // be valid but its transfers skipped for want of funds.
    wait_until(LONG, "the bank holds 500 IDAG", || async {
        Ok(new_1.balance(bank.address()).await? >= 500 * IDAG
            && inside.balance(bank.address()).await >= 500 * IDAG)
    })
    .await?;
    let price = 4 * quantity(&new_1.call("eth_gasPrice", json!([])).await?)?;
    let pay = |from: &PqAccount, to: Address, value: u128, nonce: u64, data: Vec<u8>, gas: u64| {
        let fee = price * u128::from(gas);
        Transaction::with_data(from.address(), to, value, fee, nonce, data, gas)
            .with_chain_id(CHAIN_ID)
            .sign_pq(from)
    };
    let init = hex::decode(GASPRICE_INIT).map_err(|e| e.to_string())?;
    let deploy = pay(&bank, Address::zero(), 0, 3, init, 200_000)?;
    let block = inside
        .publish(&[
            pay(&bank, alice.address(), 100 * IDAG, 0, vec![], 27_000)?,
            pay(&bank, dave.address(), 100 * IDAG, 1, vec![], 27_000)?,
            pay(&bank, carol.address(), 100 * IDAG, 2, vec![], 27_000)?,
            deploy.clone(),
            pay(&bank, erin.address(), 100 * IDAG, 4, vec![], 27_000)?,
        ])
        .await?;
    report.note(&format!("accounts funded in block {}", number_of(&block)));
    let contract = new_1
        .receipt(&deploy)
        .await?
        .contract
        .ok_or("the deployment made no contract")?;
    let contract = address(&contract)?;

    // TX-14. The updated mempool refuses it. A release from before the mempool rule
    // takes it and mines it; one that has the rule refuses it at any height, so it
    // goes in a block built by hand.
    let low_gas = pay(&alice, Address([0xa1; 20]), IDAG, 0, vec![], 20_000)?;
    let answer = new_1.send(&low_gas).await;
    report.check(
        "Gas limit 20,000, below the height: an updated node's mempool refuses it",
        answer.as_ref().is_err_and(|e| e.contains("21000")),
        format!("{answer:?}"),
    );
    wait_until(SHORT, "old-mining sees the funds", || async {
        Ok(old_mining.balance(alice.address()).await? > 0)
    })
    .await?;
    let before = new_1.balance(alice.address()).await?;
    match old_mining.send(&low_gas).await {
        Ok(()) => {}
        Err(e) if e.contains("21000") => {
            report.note("old-mining's mempool refuses it too; it goes in a block built by hand");
            inside.publish(std::slice::from_ref(&low_gas)).await?;
        }
        Err(e) => return Err(e),
    }
    let receipt = new_1.receipt(&low_gas).await?;
    let paid = before
        .saturating_sub(new_1.balance(alice.address()).await?)
        .saturating_sub(IDAG);
    report.check(
        "Gas limit 20,000, below the height: valid in a block, and pays for 20,000 at most",
        receipt.number < fork && receipt.success && paid <= 20_000 * price,
        format!("block {}, paid {} gas", receipt.number, paid / price),
    );

    // TX-13, EVM-7 and EVM-8 in one block built by hand.
    let mut padded = pay(&alice, Address([0xa2; 20]), IDAG, 1, vec![], 21_000)?;
    padded.public_key = vec![1; 32];
    let (plain_old, plain_new) = (Address([0xd1; 20]), Address([0xd2; 20]));
    let to_plain = pay(&dave, plain_old, IDAG, 0, vec![1; 4], 50_000)?;
    let call = pay(&carol, contract, 0, 0, vec![1], 100_000)?;
    let before = new_1.balance(dave.address()).await?;
    let block = inside
        .publish(&[padded.clone(), to_plain.clone(), call.clone()])
        .await?;
    let receipt = new_1.receipt(&padded).await?;
    report.check(
        "Unused signature fields, below the height: valid in a block",
        receipt.number < fork && receipt.success,
        format!("block {}", receipt.number),
    );
    let receipt = new_1.receipt(&call).await?;
    let untouched = new_1.balance(plain_old).await? == 0
        && new_1.nonce(dave.address()).await? == 0
        && new_1.balance(dave.address()).await? == before;
    report.check(
        "Data to a plain address, below the height: skipped and free",
        number_of(&block) < fork && untouched,
        format!("block {}", number_of(&block)),
    );
    let seen = new_1.slot_0(contract).await?;
    let without_surcharge = u128::from(call.gas_limit - signature_surcharge(&call));
    report.check(
        "GASPRICE, below the height: higher than the price paid",
        receipt.number < fork && seen == call.fee / without_surcharge && seen > receipt.price,
        format!("seen {seen}, paid {}", receipt.price),
    );
    // Merged blocks with a wrong state root: Erin's transfer in each shows when it
    // has been merged, and its coinbase what it minted.
    let wrong_root = |index: u8| -> Res<(Transaction, Address)> {
        let to = Address([0xe1 + index; 20]);
        let transfer = pay(&erin, to, IDAG, u64::from(index), vec![], 27_000)?;
        Ok((transfer, Address([0xc1 + index; 20])))
    };
    for (index, side_branch) in [(0, false), (1, true)] {
        let (transfer, coinbase) = wrong_root(index)?;
        wrong_root_case(
            report,
            &inside,
            &[&new_1, &new_2, &old_mining, &old_idle],
            side_branch,
            &transfer,
            coinbase,
            fork,
        )
        .await?;
    }
    agree(
        report,
        "Below the height",
        &[&new_1, &new_2, &old_mining, &old_idle],
        &[alice.address(), dave.address(), carol.address()],
        contract,
    )
    .await?;

    // --- Across the height, with Stream B quiet --------------------------------
    let quiet_from = fork - QUIET_BEFORE;
    if inside.height().await >= quiet_from {
        return Err(format!(
            "the checks below the height ended at block {}, past {quiet_from}; use a larger --height",
            inside.height().await
        ));
    }
    wait_height(&new_1, quiet_from).await?;
    inside.node.mining_manager().stop_mining().await;
    report.note("Stream B stopped");
    for node in [&new_1, &new_2] {
        wait_height(node, fork + 2).await?;
    }
    // The outdated miner goes on by itself, under the old rules.
    wait_height(&old_mining, fork + 1).await?;
    let old_block = old_mining.hash_at(fork).await?.ok_or("no old block")?;
    let new_block = new_1.hash_at(fork).await?.ok_or("no new block")?;
    report.check(
        "The chain splits at the height: neither side takes the other's block",
        !new_1.has_block(&old_block).await?
            && !new_2.has_block(&old_block).await?
            && !old_mining.has_block(&new_block).await?
            && !old_idle.has_block(&new_block).await?,
        format!("old {old_block}, new {new_block}"),
    );
    let last = new_1.hash_at(fork - 1).await?.ok_or("no block before")?;
    let mut versions = Vec::new();
    for hash in [&last, &new_block] {
        let hash = irondag::types::Hash::from_hex(hash).map_err(|e| e.to_string())?;
        let chain = inside.node.blockchain();
        let block = chain.read().await.get_block_by_hash(&hash);
        versions.push(block.map(|b| b.header.hash_version));
    }
    report.check(
        "Blocks carry the new version byte from the height on",
        versions == [Some(1), Some(2)],
        format!("{versions:?} at {} and {fork}", fork - 1),
    );
    let stuck = old_idle.height().await?;
    let at = old_idle.hash_at(stuck).await?.unwrap_or_default();
    report.check(
        "The outdated node that does not mine stops at the last old-rule block",
        stuck < fork && stuck + 3 >= fork && new_1.has_block(&at).await?,
        format!("block {stuck}"),
    );
    for node in [&new_1, &new_2] {
        let health = node.health().await?;
        report.check(
            &format!("{} banned nobody", node.name),
            health["peers_banned"] == 0,
            format!("refused blocks {}", health["blocks_refused"]),
        );
        report.check(
            &format!("{} shows the fork as active", node.name),
            health["forks"][0]["active"] == true,
            health["forks"].to_string(),
        );
    }

    // --- Update the outdated nodes, data kept ----------------------------------
    old_mining.stop();
    old_idle.stop();
    old_mining.start(&args.new_node, &updated(2, &[0, 1]))?;
    old_idle.start(&args.new_node, &no_mining(updated(3, &[0, 1])))?;
    let target = new_1.hash_at(fork + 2).await?.ok_or("no block to reach")?;
    for node in [&old_mining, &old_idle] {
        let mined = node.name == old_mining.name;
        wait_until(SHORT, &format!("{} rejoins", node.name), || async {
            Ok(node.has_block(&target).await.unwrap_or(false))
        })
        .await?;
        let log = std::fs::read_to_string(node.log_path()).map_err(|e| e.to_string())?;
        let removed = log
            .lines()
            .find(|l| l.contains("blocks made under other rules"));
        report.check(
            &format!("{} rejoins after its update, with its data kept", node.name),
            removed.is_some() == mined && !node.has_block(&old_block).await?,
            match removed {
                Some(line) => line.split("Removed").last().unwrap_or(line).to_string(),
                None => "nothing had to be removed".to_string(),
            },
        );
    }

    // --- Above the height ------------------------------------------------------
    let before = new_1.balance(dave.address()).await?;
    let to_plain = pay(&dave, plain_new, IDAG, 0, vec![1; 4], 50_000)?;
    let call = pay(&carol, contract, 0, 1, vec![1], 100_000)?;
    inside.publish(&[to_plain.clone(), call.clone()]).await?;
    let receipt = new_1.receipt(&to_plain).await?;
    let spent = before.saturating_sub(new_1.balance(dave.address()).await?);
    report.check(
        "Data to a plain address, above the height: the value moves and the gas is paid",
        receipt.number >= fork
            && receipt.success
            && receipt.gas_used == 21_000 + 4 * 16
            && new_1.balance(plain_new).await? == IDAG
            && spent == IDAG + receipt.gas_used * receipt.price,
        format!("block {}, {} gas", receipt.number, receipt.gas_used),
    );
    let receipt = new_1.receipt(&call).await?;
    let seen = new_1.slot_0(contract).await?;
    report.check(
        "GASPRICE, above the height: the price paid",
        receipt.number >= fork && receipt.success && seen == receipt.price,
        format!("seen {seen}, paid {}", receipt.price),
    );

    // DAA-5. Stream B comes back after a long quiet time.
    wait_height(&new_1, fork + QUIET_AFTER).await?;
    let before = inside.stream_b().await;
    inside
        .node
        .mining_manager()
        .start_mining_streams(false, true)
        .await;
    report.note("Stream B started again");
    wait_until(SHORT, "a Stream B block after the quiet time", || async {
        Ok(inside.stream_b().await.len() > before.len())
    })
    .await?;
    let last = before.last().ok_or("no Stream B block before the fork")?;
    let after = inside.stream_b().await;
    let first = after.iter().find(|b| b.0 >= fork).ok_or("no block")?;
    report.check(
        "Stream B is eased to its minimum difficulty after a quiet time",
        last.0 < fork && last.1 > pow::INITIAL_DIFFICULTY_B && first.1 == pow::INITIAL_DIFFICULTY_B,
        format!(
            "{} at block {}, {} at block {}",
            last.1, last.0, first.1, first.0
        ),
    );
    for node in [&new_1, &new_2, &old_mining, &old_idle] {
        wait_until(
            SHORT,
            &format!("{} takes that block", node.name),
            || async { node.has_block(&first.2).await },
        )
        .await?;
    }
    report.check(
        "All four nodes work out the same difficulty and take that block",
        true,
        first.2.clone(),
    );
    for (index, side_branch) in [(2, false), (3, true)] {
        let (transfer, coinbase) = wrong_root(index)?;
        wrong_root_case(
            report,
            &inside,
            &[&new_1, &new_2, &old_mining, &old_idle],
            side_branch,
            &transfer,
            coinbase,
            fork,
        )
        .await?;
    }

    // --- A restart after the height, data kept -----------------------------------
    // The node loads its blocks through the slim block index and comes back on the
    // same chain. The log says whether it had to rebuild the index instead.
    let logged = std::fs::metadata(new_2.log_path()).map_or(0, |m| m.len()) as usize;
    new_2.stop();
    new_2.start(&args.new_node, &updated(1, &[0]))?;
    let number = new_1.height().await? + 3;
    wait_height(&new_1, number).await?;
    let target = new_1.hash_at(number).await?.ok_or("no block to reach")?;
    wait_until(SHORT, "new-2 is back on the chain", || async {
        new_2.has_block(&target).await
    })
    .await?;
    let log = std::fs::read(new_2.log_path()).map_err(|e| e.to_string())?;
    let since = String::from_utf8_lossy(log.get(logged..).unwrap_or_default());
    let rebuilt = since.contains("rebuilding it from the full blocks")
        || since.contains("Built the slim block index");
    let health = new_2.health().await?;
    report.check(
        "new-2 restarts after the height with its data kept and rejoins the chain",
        health["peers_banned"] == 0 && health["forks"][0]["active"] == true,
        format!(
            "holds block {number}; {}",
            if rebuilt {
                "rebuilt the slim block index"
            } else {
                "loaded through the slim block index"
            }
        ),
    );

    // --- The end ---------------------------------------------------------------
    wait_height(&new_1, fork + args.after).await?;
    agree(
        report,
        "At the end",
        &[&new_1, &new_2, &old_mining, &old_idle],
        &[alice.address(), dave.address(), carol.address()],
        contract,
    )
    .await?;
    for node in [&new_1, &new_2, &old_mining, &old_idle] {
        let health = node.health().await?;
        report.check(
            &format!("{} banned nobody to the end", node.name),
            health["peers_banned"] == 0,
            format!("peers {}", health["peers_connected"]),
        );
    }

    // Last, because the nodes hold an invalid block against its sender. Two each is
    // one short of a ban.
    let mut padded = pay(&alice, Address([0xa3; 20]), IDAG, 2, vec![], 21_000)?;
    padded.public_key = vec![1; 32];
    let low_gas = pay(&alice, Address([0xa4; 20]), IDAG, 2, vec![], 20_000)?;
    for (what, tx, reason) in [
        ("Unused signature fields", padded, "signature fields"),
        ("Gas limit 20,000", low_gas, "21000"),
    ] {
        let block = inside.mine(&[tx]).await?;
        let answer = inside.add(&block).await;
        report.check(
            &format!("{what}, above the height: the block is invalid"),
            answer.as_ref().is_err_and(|e| e.contains(reason)),
            format!("block {}: {answer:?}", number_of(&block)),
        );
        let refused = |health: &Value| health["blocks_refused"]["other"].as_u64().unwrap_or(0);
        let nodes = [&new_1, &new_2];
        let mut before = Vec::new();
        for node in nodes {
            before.push(refused(&node.health().await?));
        }
        inside.broadcast(&block).await?;
        for (node, before) in nodes.into_iter().zip(before) {
            let counted = wait_until(Duration::from_secs(60), "the refusal", || async {
                Ok(refused(&node.health().await?) > before)
            })
            .await;
            let held = node.has_block(&hex_of(&block.hash.0)).await?;
            report.check(
                &format!(
                    "{what}, above the height: {} refuses it from a peer",
                    node.name
                ),
                counted.is_ok() && !held,
                format!("counted {}, stored {held}", counted.is_ok()),
            );
        }
    }
    inside.node.shutdown().await
}

/// The Fork 6 rehearsal. Every node knows Fork 5 at `--height`. The updated nodes
/// and the one inside this program also know Fork 6; the outdated ones run a release
/// from before it. All five follow one chain past Fork 5, then split at Fork 6, and
/// the outdated nodes rejoin after their update. Each Fork 6 rule is used on both
/// sides of its height: the gas a transaction's data and signature need (TX-15), the
/// miner's signature over the block hash (HDR-4) and value sent to a contract
/// running its code (EVM-6).
async fn run_fork6(args: &Args, report: &mut Report, fork6: u64) -> Res<()> {
    let fork5 = args.height;
    let bank = PqAccount::new_ml_dsa_87();
    let carol = PqAccount::new_ml_dsa_87();
    let dave = PqAccount::new_ml_dsa_87();

    // --- Start ---------------------------------------------------------------
    let mut new_1 = Proc::new("new-1", 0, &args.dir);
    let mut new_2 = Proc::new("new-2", 1, &args.dir);
    let mut old_mining = Proc::new("old-mining", 2, &args.dir);
    let mut old_idle = Proc::new("old-idle", 3, &args.dir);
    let fork5_flag = ["--fork5-height".to_string(), fork5.to_string()];
    let updated = |index: u16, peers: &[u16]| {
        let mut flags = fork5_flag.to_vec();
        flags.extend([
            "--fork6-height".to_string(),
            fork6.to_string(),
            "--miner-address".to_string(),
            hex_of(&bank.address().0),
        ]);
        flags.extend(address_flags(p2p_port(index), peers));
        flags
    };
    // As in the Fork 5 run, the outdated nodes advertise a dead port.
    let outdated = |index: u16| {
        let mut flags = fork5_flag.to_vec();
        flags.extend(address_flags(p2p_port(index) + 5, &[0, 1]));
        flags.extend(["--miner-address".to_string(), hex_of(&[0x0d; 20])]);
        flags
    };
    let no_mining = |mut flags: Vec<String>| {
        flags.push("--no-mining".to_string());
        flags
    };
    new_1.start(&args.new_node, &updated(0, &[1]))?;
    new_2.start(&args.new_node, &updated(1, &[0]))?;
    old_mining.start(&args.old_node, &outdated(2))?;
    old_idle.start(&args.old_node, &no_mining(outdated(3)))?;

    let inside = Inside {
        node: Node::new(NodeConfig {
            port: p2p_port(4),
            rpc_port: p2p_port(4) + 1000,
            http_api_port: p2p_port(4) + 2000,
            miner_address: bank.address(),
            data_dir: args.dir.join("inside").display().to_string(),
            chain_id: CHAIN_ID,
            fork5_height: Some(fork5),
            fork6_height: Some(fork6),
            enable_mining: false,
            stream_b_workers: Some(1),
            bootstrap_peers: vec![loopback(p2p_port(0)), loopback(p2p_port(1))],
            advertise_addr: Some(loopback(p2p_port(4))),
            ..Default::default()
        })
        .await,
        miner: bank.address(),
        key: PqAccount::new_ml_dsa_87(),
    };
    inside.node.start().await?;
    for node in [&new_1, &new_2, &old_mining, &old_idle] {
        wait_until(SHORT, &format!("{} answers", node.name), || async {
            Ok(node.height().await.is_ok())
        })
        .await?;
    }
    let genesis = new_1.hash_at(0).await?;
    let mut same = genesis.is_some();
    for node in [&new_2, &old_mining, &old_idle] {
        same &= node.hash_at(0).await? == genesis;
    }
    report.check(
        "Old and new software start from the same genesis block",
        same,
        genesis.unwrap_or_default(),
    );
    inside
        .node
        .mining_manager()
        .start_mining_streams(false, true)
        .await;

    let health = new_1.health().await?;
    report.check(
        "An updated node shows both forks, Fork 6 still to come",
        health["forks"][0]["height"] == fork5
            && health["forks"][1]["height"] == fork6
            && health["forks"][1]["active"] == false,
        health["forks"].to_string(),
    );
    wait_until(
        SHORT,
        "new-1 counts two peers that are not ready",
        || async { Ok(new_1.health().await?["peers_not_ready"] == 2) },
    )
    .await?;
    report.check(
        "An updated node counts the peers without Fork 6 as not ready",
        true,
        "2 of 2 outdated peers",
    );
    wait_until(
        SHORT,
        "old-idle counts the updated peers as newer",
        || async { Ok(old_idle.health().await?["peers_on_newer_rules"].as_u64() >= Some(2)) },
    )
    .await?;
    report.check(
        "An outdated node warns that its updated peers run newer rules",
        true,
        "both updated peers",
    );

    // --- Funds, then past Fork 5 ---------------------------------------------
    wait_until(LONG, "the bank holds 300 IDAG", || async {
        Ok(new_1.balance(bank.address()).await? >= 300 * IDAG
            && inside.balance(bank.address()).await >= 300 * IDAG)
    })
    .await?;
    let price = 4 * quantity(&new_1.call("eth_gasPrice", json!([])).await?)?;
    let pay = |from: &PqAccount, to: Address, value: u128, nonce: u64, data: Vec<u8>, gas: u64| {
        let fee = price * u128::from(gas);
        Transaction::with_data(from.address(), to, value, fee, nonce, data, gas)
            .with_chain_id(CHAIN_ID)
            .sign_pq(from)
    };
    let init = hex::decode(GASPRICE_INIT).map_err(|e| e.to_string())?;
    let deploy = pay(&bank, Address::zero(), 0, 2, init, 200_000)?;
    let block = inside
        .publish(&[
            pay(&bank, carol.address(), 100 * IDAG, 0, vec![], 27_000)?,
            pay(&bank, dave.address(), 100 * IDAG, 1, vec![], 27_000)?,
            deploy.clone(),
        ])
        .await?;
    report.note(&format!("accounts funded in block {}", number_of(&block)));
    let contract = new_1
        .receipt(&deploy)
        .await?
        .contract
        .ok_or("the deployment made no contract")?;
    let contract = address(&contract)?;
    let accounts = [carol.address(), dave.address(), contract];
    wait_height(&new_1, fork5 + 2).await?;
    agree(
        report,
        "Past Fork 5",
        &[&new_1, &new_2, &old_mining, &old_idle],
        &accounts,
        contract,
    )
    .await?;

    // --- Below Fork 6 --------------------------------------------------------
    // TX-15. Four bytes of data need 64 gas on top of 21,000 and the 6,000 for an
    // ML-DSA-87 signature, so 27,000 is short. Every mempool refuses it, so it goes
    // in a block built by hand.
    let short_data = pay(&carol, Address([0xd1; 20]), IDAG, 0, vec![1; 4], 27_000)?;
    let answer = new_1.send(&short_data).await;
    report.check(
        "Gas below what data and signature need: an updated node's mempool refuses it",
        answer
            .as_ref()
            .is_err_and(|e| e.contains("data and signature need")),
        format!("{answer:?}"),
    );
    // EVM-6. Value sent to the contract without data runs no code below Fork 6.
    let to_contract = pay(&dave, contract, IDAG, 0, vec![], 27_000)?;
    inside
        .publish(&[short_data.clone(), to_contract.clone()])
        .await?;
    let receipt = new_1.receipt(&short_data).await?;
    report.check(
        "Gas below what data and signature need, below Fork 6: valid in a block",
        receipt.number < fork6,
        format!("block {}, success {}", receipt.number, receipt.success),
    );
    let receipt = new_1.receipt(&to_contract).await?;
    report.check(
        "Value sent to a contract without data, below Fork 6: its code does not run",
        receipt.number < fork6
            && receipt.success
            && new_1.balance(contract).await? == IDAG
            && new_1.slot_0(contract).await? == 0,
        format!("block {}, {} gas", receipt.number, receipt.gas_used),
    );
    if inside.height().await + 5 >= fork6 {
        return Err(format!(
            "the checks below Fork 6 ended at block {}; use a larger --fork6-height",
            inside.height().await
        ));
    }
    agree(
        report,
        "Below Fork 6",
        &[&new_1, &new_2, &old_mining, &old_idle],
        &accounts,
        contract,
    )
    .await?;

    // --- Across Fork 6 ---------------------------------------------------------
    for node in [&new_1, &new_2] {
        wait_height(node, fork6 + 2).await?;
    }
    wait_height(&old_mining, fork6 + 1).await?;
    let old_block = old_mining.hash_at(fork6).await?.ok_or("no old block")?;
    let new_block = new_1.hash_at(fork6).await?.ok_or("no new block")?;
    report.check(
        "The chain splits at Fork 6: neither side takes the other's block",
        !new_1.has_block(&old_block).await?
            && !new_2.has_block(&old_block).await?
            && !old_mining.has_block(&new_block).await?
            && !old_idle.has_block(&new_block).await?,
        format!("old {old_block}, new {new_block}"),
    );
    let last = new_1.hash_at(fork6 - 1).await?.ok_or("no block before")?;
    let mut versions = Vec::new();
    for hash in [&last, &new_block] {
        let hash = irondag::types::Hash::from_hex(hash).map_err(|e| e.to_string())?;
        let chain = inside.node.blockchain();
        let block = chain.read().await.get_block_by_hash(&hash);
        versions.push(block.map(|b| (b.header.hash_version, b.miner_signed_message().0)));
    }
    report.check(
        "From Fork 6 blocks carry version byte 3 and sign the block hash",
        versions
            == [
                Some((2, SignaturePurpose::BlockHeader)),
                Some((3, SignaturePurpose::BlockHashV2)),
            ],
        format!("{versions:?} at {} and {fork6}", fork6 - 1),
    );
    let stuck = old_idle.height().await?;
    let at = old_idle.hash_at(stuck).await?.unwrap_or_default();
    report.check(
        "The outdated node that does not mine stops at the last block before Fork 6",
        stuck < fork6 && stuck + 3 >= fork6 && new_1.has_block(&at).await?,
        format!("block {stuck}"),
    );
    for node in [&new_1, &new_2] {
        let health = node.health().await?;
        report.check(
            &format!("{} banned nobody", node.name),
            health["peers_banned"] == 0,
            format!("refused blocks {}", health["blocks_refused"]),
        );
        report.check(
            &format!("{} shows Fork 6 as active", node.name),
            health["forks"][1]["active"] == true,
            health["forks"].to_string(),
        );
    }

    // --- Update the outdated nodes, data kept ----------------------------------
    old_mining.stop();
    old_idle.stop();
    old_mining.start(&args.new_node, &updated(2, &[0, 1]))?;
    old_idle.start(&args.new_node, &no_mining(updated(3, &[0, 1])))?;
    let target = new_1.hash_at(fork6 + 2).await?.ok_or("no block to reach")?;
    for node in [&old_mining, &old_idle] {
        let mined = node.name == old_mining.name;
        wait_until(SHORT, &format!("{} rejoins", node.name), || async {
            Ok(node.has_block(&target).await.unwrap_or(false))
        })
        .await?;
        let log = std::fs::read_to_string(node.log_path()).map_err(|e| e.to_string())?;
        let removed = log
            .lines()
            .find(|l| l.contains("blocks made under other rules"));
        report.check(
            &format!("{} rejoins after its update, with its data kept", node.name),
            removed.is_some() == mined && !node.has_block(&old_block).await?,
            match removed {
                Some(line) => line.split("Removed").last().unwrap_or(line).to_string(),
                None => "nothing had to be removed".to_string(),
            },
        );
    }

    // --- Above Fork 6 ----------------------------------------------------------
    // EVM-6. With a plain transfer's gas the contract's code runs out of it: the
    // transfer fails, pays its gas, and the value stays. With enough gas it runs.
    let before = new_1.balance(dave.address()).await?;
    let short = pay(&dave, contract, IDAG, 1, vec![], 27_000)?;
    let paid_for = pay(&dave, contract, IDAG, 2, vec![], 100_000)?;
    inside.publish(&[short.clone(), paid_for.clone()]).await?;
    let receipt = new_1.receipt(&short).await?;
    let short_cost = receipt.gas_used * receipt.price;
    report.check(
        "Value sent to a contract with a plain transfer's gas, above Fork 6: fails and pays its gas",
        receipt.number >= fork6 && !receipt.success && short_cost > 0,
        format!("block {}, {} gas", receipt.number, receipt.gas_used),
    );
    let receipt = new_1.receipt(&paid_for).await?;
    let spent = before.saturating_sub(new_1.balance(dave.address()).await?);
    let seen = new_1.slot_0(contract).await?;
    report.check(
        "Value sent to a contract with gas for its code, above Fork 6: the code runs",
        receipt.number >= fork6
            && receipt.success
            && seen == receipt.price
            && new_1.balance(contract).await? == 2 * IDAG
            && spent == IDAG + short_cost + receipt.gas_used * receipt.price,
        format!(
            "block {}, {} gas, GASPRICE {seen}",
            receipt.number, receipt.gas_used
        ),
    );

    // --- A restart after Fork 6, data kept ----------------------------------------
    let logged = std::fs::metadata(new_2.log_path()).map_or(0, |m| m.len()) as usize;
    new_2.stop();
    new_2.start(&args.new_node, &updated(1, &[0]))?;
    let number = new_1.height().await? + 3;
    wait_height(&new_1, number).await?;
    let target = new_1.hash_at(number).await?.ok_or("no block to reach")?;
    wait_until(SHORT, "new-2 is back on the chain", || async {
        new_2.has_block(&target).await
    })
    .await?;
    let log = std::fs::read(new_2.log_path()).map_err(|e| e.to_string())?;
    let since = String::from_utf8_lossy(log.get(logged..).unwrap_or_default());
    let rebuilt = since.contains("rebuilding it from the full blocks")
        || since.contains("Built the slim block index");
    let health = new_2.health().await?;
    report.check(
        "new-2 restarts after Fork 6 with its data kept and rejoins the chain",
        health["peers_banned"] == 0 && health["forks"][1]["active"] == true,
        format!(
            "holds block {number}; {}",
            if rebuilt {
                "rebuilt the slim block index"
            } else {
                "loaded through the slim block index"
            }
        ),
    );

    // --- The end ---------------------------------------------------------------
    wait_height(&new_1, fork6 + args.after).await?;
    agree(
        report,
        "At the end",
        &[&new_1, &new_2, &old_mining, &old_idle],
        &accounts,
        contract,
    )
    .await?;
    for node in [&new_1, &new_2, &old_mining, &old_idle] {
        let health = node.health().await?;
        report.check(
            &format!("{} banned nobody to the end", node.name),
            health["peers_banned"] == 0,
            format!("peers {}", health["peers_connected"]),
        );
    }

    // Last, because the nodes hold an invalid block against its sender. Two each is
    // one short of a ban.
    let short_data = pay(&carol, Address([0xd2; 20]), IDAG, 1, vec![1; 4], 27_000)?;
    let tx15 = inside.mine(&[short_data]).await?;
    // A block whose miner signed the header the way blocks below Fork 6 do.
    let mut old_signature = inside.mine(&[]).await?;
    let message = old_signature.header.calculate_signing_hash();
    old_signature.header.pq_signature =
        Some(inside.key.sign(SignaturePurpose::BlockHeader, &message)?);
    for (what, block, reason) in [
        (
            "Gas below what data and signature need",
            tx15,
            "data and signature need",
        ),
        (
            "A header signed the old way",
            old_signature,
            "signature does not verify",
        ),
    ] {
        let answer = inside.add(&block).await;
        report.check(
            &format!("{what}, above Fork 6: the block is invalid"),
            answer.as_ref().is_err_and(|e| e.contains(reason)),
            format!("block {}: {answer:?}", number_of(&block)),
        );
        let refused = |health: &Value| {
            health["blocks_refused"].as_object().map_or(0, |counts| {
                counts.values().filter_map(Value::as_u64).sum::<u64>()
            })
        };
        let nodes = [&new_1, &new_2];
        let mut before = Vec::new();
        for node in nodes {
            before.push(refused(&node.health().await?));
        }
        inside.broadcast(&block).await?;
        for (node, before) in nodes.into_iter().zip(before) {
            let counted = wait_until(Duration::from_secs(60), "the refusal", || async {
                Ok(refused(&node.health().await?) > before)
            })
            .await;
            let held = node.has_block(&hex_of(&block.hash.0)).await?;
            report.check(
                &format!("{what}, above Fork 6: {} refuses it from a peer", node.name),
                counted.is_ok() && !held,
                format!("counted {}, stored {held}", counted.is_ok()),
            );
        }
    }
    inside.node.shutdown().await
}

/// Check that these nodes hold the same chain and the same state. A block commits the
/// state its selected parent left, so a node that holds a recent block agrees on the
/// state below it; the accounts and the contract are compared as well.
async fn agree(
    report: &mut Report,
    when: &str,
    nodes: &[&Proc],
    accounts: &[Address],
    contract: Address,
) -> Res<()> {
    let first = nodes[0];
    let number = first.height().await?.saturating_sub(5);
    let hash = first.hash_at(number).await?.ok_or("no recent block")?;
    let expected = first.state(accounts, contract).await?;
    for node in nodes {
        wait_until(SHORT, &format!("{} holds {hash}", node.name), || async {
            Ok(node.has_block(&hash).await? && node.state(accounts, contract).await? == expected)
        })
        .await?;
    }
    report.check(
        &format!("{when}: every node has the same chain and state"),
        true,
        format!("{} nodes at block {number}, {hash}", nodes.len()),
    );
    Ok(())
}

/// A block that declares a wrong state root, merged as blue by a chain block. Below
/// the height it mints as any blue block does; from the height on its transactions
/// apply and it mints nothing. In case 1 its selected parent is on the merging
/// block's selected chain. In case 2 it sits on a side branch, so a node moves its
/// state to that branch to find the root the block should have declared. Its
/// `transfer` shows when a chain block has merged it.
async fn wrong_root_case(
    report: &mut Report,
    inside: &Inside,
    nodes: &[&Proc],
    side_branch: bool,
    transfer: &Transaction,
    coinbase: Address,
    fork: u64,
) -> Res<()> {
    let block = if side_branch {
        // A valid block on a chain block four numbers below the tip, then the
        // wrong-root block on it alone. Its root can't be checked on arrival, so it
        // stays a tip that miners name.
        let mut tries = 0;
        let side = loop {
            let parent = inside.chain_block_back(4).await;
            let mined = match parent {
                Some(parent) => inside.mine_on(Some(&[parent]), &[], None).await,
                None => Err("no chain block four numbers back".to_string()),
            };
            match mined {
                Ok(block) => break block,
                Err(e) if tries == 5 => return Err(e),
                Err(_) => {
                    tries += 1;
                    pause().await;
                }
            }
        };
        inside.add(&side).await?;
        inside.broadcast(&side).await?;
        let txs = std::slice::from_ref(transfer);
        inside
            .publish_wrong_root(Some(&[side.hash]), coinbase, txs)
            .await?
    } else {
        let block = inside
            .publish_wrong_root(None, coinbase, std::slice::from_ref(transfer))
            .await?;
        inside.merge(&block).await?;
        block
    };
    for node in nodes {
        let what = format!("{} applies the transfer in the wrong-root block", node.name);
        wait_until(SHORT, &what, || async {
            Ok(node.balance(transfer.to).await? == transfer.value)
        })
        .await?;
    }
    let mut minted = Vec::new();
    for node in nodes {
        minted.push(node.balance(coinbase).await?);
    }
    let above = number_of(&block) >= fork;
    let same = minted.windows(2).all(|pair| pair[0] == pair[1]);
    let what = format!(
        "A merged block with a wrong state root, case {}, {}: {}",
        if side_branch { 2 } else { 1 },
        if above {
            "above the height"
        } else {
            "below the height"
        },
        if above {
            "its transactions apply and it mints nothing"
        } else {
            "it mints as before"
        }
    );
    report.check(
        &what,
        same && (minted[0] == 0) == above,
        format!("block {}, minted {:?}", number_of(&block), minted),
    );
    Ok(())
}

async fn wait_height(node: &Proc, number: u64) -> Res<()> {
    let what = format!("{} at block {number}", node.name);
    wait_until(LONG, &what, || async { Ok(node.height().await? >= number) }).await
}

/// Ask every two seconds until the answer is yes. An error counts as "not yet": a busy
/// or starting node may miss a request.
async fn wait_until<F, Fut>(limit: Duration, what: &str, mut done: F) -> Res<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Res<bool>>,
{
    let start = Instant::now();
    loop {
        let answer = done().await;
        if answer == Ok(true) {
            return Ok(());
        }
        if start.elapsed() > limit {
            let error = answer.err().unwrap_or_default();
            return Err(format!("gave up waiting: {what} {error}"));
        }
        pause().await;
    }
}

async fn pause() {
    tokio::time::sleep(Duration::from_secs(2)).await;
}

fn p2p_port(index: u16) -> u16 {
    56_401 + 10 * index
}

fn loopback(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

/// `--advertise` this port and `--peer` the nodes with these indexes.
fn address_flags(advertised: u16, peers: &[u16]) -> Vec<String> {
    let mut flags = vec!["--advertise".to_string(), loopback(advertised)];
    for peer in peers {
        flags.extend(["--peer".to_string(), loopback(p2p_port(*peer))]);
    }
    flags
}

fn number_of(block: &Block) -> u64 {
    block.header.block_number
}

fn hex_of(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn address(text: &str) -> Res<Address> {
    let bytes = hex::decode(text.trim_start_matches("0x")).map_err(|e| e.to_string())?;
    Ok(Address(
        bytes
            .try_into()
            .map_err(|_| format!("bad address {text}"))?,
    ))
}

fn quantity(value: &Value) -> Res<u128> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("not a number: {value}"))?;
    let digits = text.trim_start_matches("0x").trim_start_matches('0');
    if digits.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(digits, 16).map_err(|e| format!("{text}: {e}"))
}
