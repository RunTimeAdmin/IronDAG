//! Node implementation

use crate::blockchain::Blockchain;
use crate::consensus::forks::ForkSchedule;
use crate::mining::MiningManager;
use crate::network::NetworkManager;
use crate::pow;
use crate::rpc::RpcServer;
use crate::storage::{Database, StorageConfig};
use crate::types::{Address, GenesisConfig, DEFAULT_CHAIN_ID};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

/// Node configuration
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub port: u16,
    pub rpc_port: u16,
    /// Address the JSON-RPC server listens on. Loopback by default; set to 0.0.0.0
    /// (or a specific interface) only to expose RPC, ideally behind TLS or a reverse proxy.
    pub rpc_bind: std::net::IpAddr,
    pub miner_address: Address,
    pub data_dir: String,
    /// Chain ID for network identification and EIP-155
    pub chain_id: u64,
    /// Height of Fork 5, to rehearse it on a private chain (`--fork5-height`).
    /// Refused on the public chain, whose height is in the code.
    pub fork5_height: Option<u64>,
    /// Height of Fork 6, to rehearse it on a private chain (`--fork6-height`). It
    /// needs a Fork 5 height at or below it, and is refused on the public chain.
    pub fork6_height: Option<u64>,
    /// The same for Fork 7 (`--fork7-height`), at or above Fork 6.
    pub fork7_height: Option<u64>,
    /// Enable mining (set to false for RPC-only mode)
    pub enable_mining: bool,
    /// Single-stream mining mode (only Stream A)
    /// Reduces CPU usage by ~66% - useful for resource-constrained VPS
    pub single_stream: bool,
    /// Bootstrap peers (initial peers to connect to on start)
    pub bootstrap_peers: Vec<String>,
    /// Advertise address for P2P handshake (e.g. public IP:port). If unset, 0.0.0.0 is advertised as 127.0.0.1.
    pub advertise_addr: Option<String>,
    /// Max P2P peers (0 = no limit). Enforced when connecting.
    pub max_peers: u32,
    /// When true and advertise_addr is unset, try STUN (stun.l.google.com) to discover public IP for handshake.
    pub try_stun_discovery: bool,
    /// Genesis allocations for pre-funded addresses (loaded from --genesis-file)
    pub genesis_allocations: Vec<crate::types::GenesisAllocation>,
    /// Path to genesis allocations JSON file
    pub genesis_file: Option<String>,
    /// Expected genesis block hash (`--genesis-hash`). When set, the node refuses
    /// to start on any other genesis, new or stored (SEC-17).
    pub genesis_hash: Option<crate::types::Hash>,
    /// Path to TLS certificate file (PEM format) for HTTPS RPC
    pub tls_cert_path: Option<String>,
    /// Path to TLS private key file (PEM format) for HTTPS RPC
    pub tls_key_path: Option<String>,
    /// CORS allowed origins for RPC server (e.g., ["https://irondag.io", "https://explorer.irondag.io"])
    /// Use ["*"] to allow all origins (for local development only)
    pub cors_allowed_origins: Vec<String>,
    /// Disable RPC authentication (dev only, NOT for production)
    pub rpc_no_auth: bool,
    /// Static RPC API key. If set, used instead of the auto-generated key and survives restarts.
    /// Set via --rpc-api-key <KEY> or the IRONDAG_API_KEY environment variable.
    pub rpc_api_key: Option<String>,
    /// Disable TLS warning for non-localhost RPC (for operators running behind reverse proxy)
    pub disable_tls_warning: bool,
    /// Database page cache in megabytes (default: 256)
    pub db_cache_mb: u64,
    /// Stream B hash workers, each holding one 64 MiB buffer from startup (N-8).
    /// `None`: one per CPU, at most `STREAM_B_MEMORY_BUDGET` worth.
    pub stream_b_workers: Option<usize>,
    /// How often database writes are made durable, in milliseconds (default: 200)
    pub db_flush_ms: u64,
    /// Most parents a block this node mines names (`--ghostdag-k`, default 4). Not
    /// the k-cluster parameter of consensus, which is the constant `KCLUSTER_K`.
    pub ghostdag_k: usize,
    /// RPC rate limit: maximum requests per minute per IP (default: 1000)
    pub rpc_rate_limit: u32,
    /// RPC burst size: burst allowance for rate limiting (default: 50)
    pub rpc_burst_size: u32,
    /// Raw transaction submissions allowed per IP per minute (default: 100)
    pub rpc_tx_submit_limit: u32,
    /// Reverse proxy whose `X-Real-IP` header names the client, for the per-IP
    /// limits (default: none)
    pub rpc_trusted_proxy: Option<std::net::IpAddr>,
    /// Enable experimental gRPC v2 server
    pub enable_grpc_v2: bool,
    /// QUIC connection idle timeout in seconds (default: 30)
    pub quic_idle_timeout_secs: u64,
    /// Explicitly configured public IP for P2P handshake (skips UDP discovery)
    pub public_ip: Option<std::net::IpAddr>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            port: 8080,
            rpc_port: 8546,
            rpc_bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            miner_address: crate::mining::PLACEHOLDER_MINER,
            data_dir: "data".to_string(),
            chain_id: DEFAULT_CHAIN_ID, // Changed from 1337 to force MetaMask reset
            fork5_height: None,
            fork6_height: None,
            fork7_height: None,
            enable_mining: true,  // Enabled by default
            single_stream: false, // BraidCore by default; use --single-stream for reduced CPU
            bootstrap_peers: vec![],
            advertise_addr: None,
            max_peers: 50,
            try_stun_discovery: false,
            genesis_allocations: Vec::new(),
            genesis_file: None,
            genesis_hash: None,
            tls_cert_path: None,
            tls_key_path: None,
            cors_allowed_origins: vec![
                "http://localhost:3000".to_string(),
                "http://localhost:8080".to_string(),
                "http://127.0.0.1:3000".to_string(),
                "http://127.0.0.1:8080".to_string(),
            ],
            rpc_no_auth: false, // Auth enabled by default (secure-by-default)
            rpc_api_key: std::env::var("IRONDAG_API_KEY").ok(),
            disable_tls_warning: false, // TLS warning enabled by default
            db_cache_mb: 256,           // Default: 256MB cache
            stream_b_workers: None,     // Default: one per CPU, within the budget
            db_flush_ms: 200,           // 200ms for faster durability on crash
            ghostdag_k: 4,              // Default: up to 4 parents per mined block
            rpc_rate_limit: 1000,       // Default: 1000 requests/minute per IP
            rpc_burst_size: 50,         // Default: 50 burst allowance
            rpc_tx_submit_limit: TX_SUBMIT_PER_MINUTE,
            rpc_trusted_proxy: None,
            enable_grpc_v2: false,      // Default: disabled (experimental)
            quic_idle_timeout_secs: 30, // Default: 30 seconds
            public_ip: None,            // Default: use UDP discovery
        }
    }
}

impl NodeConfig {
    /// Where this machine reaches the node's JSON-RPC server.
    pub fn rpc_url(&self) -> String {
        let scheme = if self.tls_cert_path.is_some() && self.tls_key_path.is_some() {
            "https"
        } else {
            "http"
        };
        // A server on every address answers on loopback too.
        let host = match self.rpc_bind {
            IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        format!("{}://{}", scheme, SocketAddr::new(host, self.rpc_port))
    }
}

/// Node
pub struct Node {
    config: NodeConfig,
    /// Why the stored chain could not be opened, loaded or brought up to date. `start`
    /// refuses to run with it, instead of running on an empty in-memory chain.
    storage_error: Option<String>,
    blockchain: Arc<RwLock<Blockchain>>,
    mining_manager: Arc<MiningManager>,
    network_manager: Arc<NetworkManager>,
    rpc_server: Arc<RpcServer>,
    metrics: Option<crate::metrics::MetricsHandle>,
    shutdown_signal: Arc<tokio::sync::Notify>,
    ready: Arc<tokio::sync::RwLock<bool>>, // Ready flag for startup sequencing
    /// Peers this node dialled (`connect_peer`). The sync task redials them when
    /// their connection drops.
    active_catchup_peers: Arc<tokio::sync::RwLock<HashSet<SocketAddr>>>,
}

impl Node {
    pub async fn new(config: NodeConfig) -> Self {
        // Build storage config from node config
        let storage_config = StorageConfig {
            cache_capacity: config.db_cache_mb * 1024 * 1024, // Convert MB to bytes
            flush_every_ms: Some(config.db_flush_ms),
            ..Default::default()
        };

        // Create or open database
        let mut storage_error: Option<String> = None;
        let database = match Database::open_with_config(&config.data_dir, storage_config) {
            Ok(db) => {
                info!(
                    "Opened database at: {} (cache: {}MB, flush: {}ms)",
                    config.data_dir, config.db_cache_mb, config.db_flush_ms
                );
                Some(Arc::new(db))
            }
            Err(e) => {
                error!("Failed to open database: {}", e);
                storage_error = Some(e.to_string());
                None
            }
        };

        // Create metrics collector
        let metrics = match crate::metrics::create_metrics() {
            Ok(m) => {
                info!("Metrics collection enabled");
                Some(m)
            }
            Err(e) => {
                warn!("Failed to create metrics: {}. Metrics disabled.", e);
                None
            }
        };

        // Create blockchain with or without storage
        let ghostdag_k = config.ghostdag_k;
        let reopen_db = database.clone();
        let mut blockchain = if let Some(db) = database {
            let db_for_blockchain = db.clone();
            let db_for_evm = db.clone();
            match Blockchain::with_storage_and_k(db_for_blockchain, ghostdag_k) {
                Ok(mut bc) => {
                    bc.evm_enabled = true;
                    bc.evm_executor = Some(crate::evm::EvmTransactionExecutor::with_database(
                        db_for_evm,
                    ));
                    info!("Loaded blockchain state from storage");
                    info!("EVM enabled for smart contract support with persistent storage");
                    info!(
                        "Mined blocks name up to {} parents (--ghostdag-k); consensus k = {}",
                        ghostdag_k,
                        crate::consensus::kcluster::KCLUSTER_K
                    );
                    bc
                }
                Err(e) => {
                    error!("Failed to load the stored chain: {}", e);
                    storage_error = Some(e.to_string());
                    let mut bc = Blockchain::new();
                    bc.evm_enabled = true;
                    bc.evm_executor = Some(crate::evm::EvmTransactionExecutor::new());
                    info!("EVM enabled for smart contract support (in-memory only)");
                    bc
                }
            }
        } else {
            let mut bc = Blockchain::new();
            bc.evm_enabled = true;
            bc.evm_executor = Some(crate::evm::EvmTransactionExecutor::new());
            info!("EVM enabled for smart contract support (in-memory only)");
            bc
        };

        // Set chain_id from config
        blockchain.set_chain_id(config.chain_id);
        let forks = match ForkSchedule::for_chain(
            config.chain_id,
            config.fork5_height,
            config.fork6_height,
            config.fork7_height,
        ) {
            Ok(forks) => forks,
            Err(e) => {
                error!("Bad fork height: {}", e);
                storage_error = Some(e);
                ForkSchedule::default()
            }
        };
        blockchain.set_forks(forks);
        if let Some(height) = forks.fork5_height() {
            info!("Fork 5 rules apply from block {}", height);
        }
        if let Some(height) = forks.fork6_height() {
            info!("Fork 6 rules apply from block {}", height);
        }
        if let Some(height) = forks.fork7_height() {
            info!("Fork 7 rules apply from block {}", height);
        }

        // The fork heights follow the chain ID, so with the wrong one the blocks of the
        // stored chain would look like blocks made under other rules and be removed.
        if let (None, Some(db)) = (&storage_error, &reopen_db) {
            if let Err(e) = db.has_chain_id(config.chain_id) {
                error!("{}", e);
                storage_error = Some(e);
            }
        }

        // Blocks this node stored under other rules, if it was updated after a fork
        // began. The chain is opened again without them.
        if storage_error.is_none() {
            match blockchain.discard_wrong_rules_blocks().await {
                Ok(0) => {}
                Ok(count) => {
                    info!("Removed {} blocks made under other rules", count);
                    let db = reopen_db.expect("stored blocks were removed, so there is a database");
                    match Blockchain::with_storage_and_k(db.clone(), ghostdag_k) {
                        Ok(mut bc) => {
                            bc.evm_enabled = true;
                            bc.evm_executor =
                                Some(crate::evm::EvmTransactionExecutor::with_database(db));
                            bc.set_chain_id(config.chain_id);
                            bc.set_forks(forks);
                            blockchain = bc;
                        }
                        Err(e) => {
                            error!("Failed to load the stored chain: {}", e);
                            storage_error = Some(e.to_string());
                        }
                    }
                }
                Err(e) => {
                    error!("Failed to remove blocks made under other rules: {}", e);
                    storage_error = Some(e.to_string());
                }
            }
        }

        // With the EVM attached: bring state to the best
        // tip, in case the node stopped between storing a block and applying it.
        if storage_error.is_none() {
            if let Err(e) = blockchain.resume().await {
                error!("Failed to bring the stored chain up to date: {}", e);
                storage_error = Some(e.to_string());
            }
        }

        let blockchain_arc = Arc::new(RwLock::new(blockchain));

        // Create mining manager
        let mut mining_manager = MiningManager::new(blockchain_arc.clone(), config.miner_address);

        if let Some(ref metrics) = metrics {
            mining_manager.set_metrics(metrics.clone());
        }

        // Share GhostDAG between Blockchain and MiningManager for parent selection
        {
            let bc = blockchain_arc.read().await;
            if let Some(ghostdag) = bc.ghostdag() {
                mining_manager.set_ghostdag(ghostdag);
                info!("GhostDAG consensus integrated with mining layer");
            }
        }

        // Initialize rustls crypto provider for QUIC (must be done before any TLS operations)
        crate::quic_transport::init_crypto_provider();

        // Create network manager
        // Bind to 0.0.0.0 to allow external P2P connections
        let listen_addr = format!("0.0.0.0:{}", config.port)
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| "0.0.0.0:8080".parse().unwrap());

        let mut network_manager = NetworkManager::new_with_data_dir(
            blockchain_arc.clone(),
            listen_addr,
            &config.data_dir,
        );
        if let Some(ref addr) = config.advertise_addr {
            network_manager.set_advertise_addr(addr.clone());
        } else if config.try_stun_discovery {
            if let Some(public_addr) =
                crate::network::stun::discover_public_addr(listen_addr.port()).await
            {
                network_manager.set_advertise_addr(public_addr.clone());
                info!("STUN: advertising public address {}", public_addr);
            } else {
                warn!("STUN: no public address found; set it with --advertise");
            }
        }
        if config.max_peers > 0 {
            network_manager.set_max_peers(config.max_peers);
        }
        network_manager.set_forks(forks);
        // Set public IP if configured (skips UDP discovery)
        if let Some(public_ip) = config.public_ip {
            network_manager.set_public_ip(public_ip);
        }
        // Set QUIC idle timeout from config
        network_manager.set_quic_idle_timeout(config.quic_idle_timeout_secs);
        // Noise Protocol encryption has been replaced by QUIC TLS 1.3
        // The noise_encryption config option is deprecated and ignored
        // Channel for peer exchange: when we receive Peers message we send addrs here; task calls connect_peer
        let (peer_connect_tx, mut peer_connect_rx) = mpsc::channel(64);
        network_manager.set_peer_connect_tx(peer_connect_tx);

        // Before the network starts, so every connection handler can put gossiped
        // transactions in the mempool.
        let mining_manager = Arc::new(mining_manager);
        network_manager.set_mining_manager(&mining_manager);

        let network_manager = Arc::new(network_manager);
        let nm_for_peer = network_manager.clone();
        tokio::spawn(async move {
            // A few dials at once: one at a time, an address that never answers held
            // up every dial behind it for the whole connect timeout, about 90 s each.
            // Each dial runs to its end, so none is cancelled half recorded.
            let dial_slots = Arc::new(tokio::sync::Semaphore::new(PEER_DIALS_AT_ONCE));
            while let Some(addr) = peer_connect_rx.recv().await {
                let Ok(slot) = dial_slots.clone().acquire_owned().await else {
                    break;
                };
                let network = nm_for_peer.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    if let Err(e) = network.connect_peer(addr).await {
                        warn!("  Peer exchange connect to {}: {}", addr, e);
                    }
                });
            }
        });

        // Start periodic peer exchange task (every 90 seconds)
        network_manager.start_periodic_peer_exchange();
        info!("Started periodic peer exchange task (90 s interval)");

        // CRITICAL: Set network manager in mining manager for block broadcasting
        // This enables block propagation when blocks are mined
        mining_manager.set_network(network_manager.clone()).await;

        // Create RPC server
        // Use the without_auth variant when rpc_no_auth is enabled (dev only)
        let mut rpc_server: RpcServer = if config.rpc_no_auth {
            warn!("RPC authentication disabled. Do not use in production.");
            RpcServer::without_auth_with_chain_id(blockchain_arc.clone(), config.chain_id)
        } else if let Some(key) = &config.rpc_api_key {
            println!("RPC API Key loaded from configuration (static key active).");
            RpcServer::with_chain_id_and_auth(blockchain_arc.clone(), config.chain_id, key.clone())
        } else {
            // Default: auth enabled with a new key at each start, printed for the operator
            RpcServer::new_with_chain_id(blockchain_arc.clone(), config.chain_id)
        };

        rpc_server.set_miner_address(config.miner_address);
        rpc_server.set_data_dir(&config.data_dir);
        rpc_server.set_trusted_proxy(config.rpc_trusted_proxy);

        // Set mining manager in RPC server for fairness metrics
        rpc_server.set_mining_manager(mining_manager.clone());

        // Set network manager in RPC server for peer count
        rpc_server.set_network_manager(network_manager.clone());

        // Configure per-IP rate limiter with configurable limits
        let rate_limit_tokens_per_second = config.rpc_rate_limit as f64 / 60.0;
        let per_ip_limiter = Arc::new(crate::rpc::rate_limit::PerIpRateLimiter::new(
            config.rpc_burst_size,
            rate_limit_tokens_per_second,
        ));
        rpc_server.set_per_ip_rate_limiter(per_ip_limiter);
        // Separate, tighter budget for raw transaction submission per IP.
        rpc_server.set_tx_submission_rate_limiter(Arc::new(
            crate::rpc::rate_limit::PerIpRateLimiter::new(
                tx_submit_burst(config.rpc_tx_submit_limit),
                config.rpc_tx_submit_limit as f64 / 60.0,
            ),
        ));
        info!(
            "RPC rate limiter configured: {} requests/min per IP, burst size {}",
            config.rpc_rate_limit, config.rpc_burst_size
        );

        let rpc_server = Arc::new(rpc_server);

        // Create ready flag (starts as false until initialization completes)
        let ready = Arc::new(tokio::sync::RwLock::new(false));

        Self {
            config,
            storage_error,
            blockchain: blockchain_arc,
            mining_manager,
            network_manager,
            rpc_server,
            metrics,
            shutdown_signal: Arc::new(tokio::sync::Notify::new()),
            ready,
            active_catchup_peers: Arc::new(tokio::sync::RwLock::new(HashSet::new())),
        }
    }

    /// Start the node
    /// Every two seconds, put the transactions a branch switch undid back in the
    /// pool (D3b-4), whatever caused the switch: a mined block, a peer's block or a
    /// sync batch. The pool's admission checks drop the ones that no longer fit.
    /// Every ten seconds, also drop the ones that expired or that the chain applied.
    /// Both run on nodes that do not mine too.
    fn tend_pools(&self) {
        let blockchain = self.blockchain.clone();
        let mining_manager = self.mining_manager.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(2));
            let mut round = 0u64;
            loop {
                interval.tick().await;
                // Before the undone ones go back, so one undone meanwhile is not lost.
                if round.is_multiple_of(5) {
                    mining_manager.clean_pools().await;
                }
                round += 1;
                let reorged = blockchain.write().await.take_reorged_transactions();
                for tx in reorged {
                    let hash = tx.hash;
                    if let Err(e) = mining_manager.add_transaction(tx).await {
                        debug!(tx = %hash, error = %e, "Undone transaction not returned to the pool");
                    }
                }
            }
        });
    }

    pub async fn start(&self) -> Result<(), String> {
        if let Some(ref e) = self.storage_error {
            return Err(format!(
                "Cannot start: the stored chain in {} could not be loaded ({}). \
                 Fix or move the data directory; the node does not fall back to an empty chain.",
                self.config.data_dir, e
            ));
        }
        check_rpc_exposure(self.config.rpc_bind, self.config.rpc_no_auth)?;
        // Allocate the Stream B hash buffers now, so a node that cannot fails here.
        let stream_b_pool = crate::pow::init_stream_b_pool(self.config.stream_b_workers)?;
        info!("Starting IronDAG Node...");
        info!(
            "  Stream B hash pool: {} workers, {} KiB each, {} MiB held for the node's life (--stream-b-workers to change)",
            stream_b_pool.size,
            crate::pow::STREAM_B_BUFFER_BYTES / 1024,
            stream_b_pool.size * crate::pow::STREAM_B_BUFFER_BYTES / (1024 * 1024)
        );
        info!(
            "  Miner Address: {}",
            hex::encode(self.config.miner_address)
        );
        info!("  Data Directory: {}", self.config.data_dir);
        if self.config.enable_mining {
            info!("  Mining: ON");
            if self.config.miner_address == crate::mining::PLACEHOLDER_MINER {
                warn!(
                    "No --miner-address set: block rewards are paid to the placeholder 0x{}, which no one controls. Set it to your wallet's post-quantum address.",
                    hex::encode(self.config.miner_address)
                );
            }
        } else {
            info!("  Mining: OFF (sync-only / RPC-only node)");
        }

        // Create genesis block (only if blockchain is empty)
        // Use deterministic genesis so all nodes start with the same chain
        {
            let mut blockchain = self.blockchain.write().await;

            // GENESIS PERSISTENCE GUARD: Check both in-memory AND database storage
            // This prevents recreating genesis with a different hash when:
            // - Sled has a genesis block but in-memory cache is empty (partial load)
            // - Node was restarted and load_from_storage hasn't run yet
            // A read error stops the node: taken as an empty store, it would start a
            // second chain over the stored one.
            let needs_genesis = tokio::task::block_in_place(|| {
                let in_memory_empty = blockchain.get_block_count() == 0;
                if !in_memory_empty {
                    Ok(false) // In-memory has blocks, no genesis needed
                } else {
                    // In-memory is empty, check database storage
                    blockchain.has_blocks_in_storage().map(|stored| !stored)
                }
            })
            .map_err(|e| format!("Could not check the database for a stored chain: {}", e))?;

            if needs_genesis {
                // Load genesis config from file if specified (JSON or TOML; errors stop
                // the node rather than fall back), otherwise use the default (no allocations)
                let genesis_config = if let Some(ref genesis_file) = self.config.genesis_file {
                    let loaded = GenesisConfig::load(std::path::Path::new(genesis_file))?;
                    if loaded.chain_id != self.config.chain_id {
                        return Err(format!(
                            "Genesis file {} is for chain {}, but this node runs chain {}",
                            genesis_file, loaded.chain_id, self.config.chain_id
                        ));
                    }
                    loaded
                } else {
                    GenesisConfig::default()
                };

                // Merge CLI-specified allocations with config file allocations
                let mut all_allocations = genesis_config.allocations.clone();
                for alloc in &self.config.genesis_allocations {
                    all_allocations.push(alloc.clone());
                }

                // Validate all allocations before applying, including proof that each
                // address belongs to a post-quantum key (D0b)
                for alloc in &all_allocations {
                    if let Err(e) = alloc
                        .validate()
                        .and_then(|_| alloc.verify_pq_ownership(self.config.chain_id))
                    {
                        return Err(format!(
                            "Invalid genesis allocation for '{}': {}",
                            alloc.address, e
                        ));
                    }
                }

                // Check for duplicate addresses
                let mut seen_addresses: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                for alloc in &all_allocations {
                    let normalized = alloc.normalized_address();
                    if !seen_addresses.insert(normalized.clone()) {
                        return Err(format!(
                            "Duplicate address in genesis allocations: 0x{}",
                            normalized
                        ));
                    }
                }

                // Sort allocations by address for deterministic ordering
                all_allocations.sort();

                let allocations_digest = GenesisConfig::allocations_digest(&all_allocations)?;
                let genesis = create_deterministic_genesis(
                    &genesis_config,
                    self.config.chain_id,
                    allocations_digest,
                );
                let genesis_hash = genesis.hash;

                // Log genesis hash for debugging multi-node sync
                info!("GENESIS HASH: 0x{}", hex::encode(genesis_hash));
                // Checked before anything is written, so a wrong pin leaves no data.
                check_genesis_pin(self.config.genesis_hash, genesis_hash)?;

                // Allocations first, in one write, then the block (`add_genesis`).
                blockchain.add_genesis(genesis, &all_allocations).await?;

                info!(
                    "Genesis block created (deterministic) with chain_id: {}",
                    self.config.chain_id
                );
            } else {
                let block_count = tokio::task::block_in_place(|| blockchain.get_block_count());
                info!("Loaded existing blockchain ({} blocks)", block_count);
                blockchain.check_genesis_supply()?;
                match blockchain.genesis_hash() {
                    Some(genesis_hash) => {
                        info!("GENESIS HASH: 0x{}", hex::encode(genesis_hash));
                        check_genesis_pin(self.config.genesis_hash, genesis_hash)?;
                    }
                    None if self.config.genesis_hash.is_some() => {
                        return Err(
                            "No genesis block in the stored chain to check --genesis-hash against"
                                .to_string(),
                        );
                    }
                    None => {}
                }
            }

            // A data directory keeps the chain ID it was first run with. The genesis
            // hash commits to it, but is checked only when --genesis-hash is set.
            if let Some(database) = blockchain.database() {
                if database.check_chain_id(self.config.chain_id)? {
                    info!(
                        "Stamped the data directory with chain ID {}",
                        self.config.chain_id
                    );
                }
            }
        }

        // Pin configured peers (`id@IP:PORT`, D5-4) before the network loads its
        // saved peers, so a config pin wins over a saved one.
        for peer in &self.config.bootstrap_peers {
            if let Ok((addr, Some(node_id))) = crate::network::parse_peer(peer) {
                self.network_manager.pin_peer(addr, node_id).await;
            }
        }

        // Start network layer
        self.network_manager
            .start()
            .await
            .map_err(|e| e.to_string())?;
        info!("P2P Network started on port {}", self.config.port);

        // Saved peers (peer persistence) are dialled with the bootstrap peers below.
        let saved_peers = load_peers(&self.config.data_dir).await.unwrap_or_else(|e| {
            warn!("Starting without the saved peers: {}", e);
            Vec::new()
        });
        let mut saved_addrs = Vec::with_capacity(saved_peers.len());
        for (addr, node_id) in saved_peers {
            if let Some(node_id) = node_id {
                self.network_manager.pin_saved_peer(addr, node_id).await;
            }
            saved_addrs.push(addr);
        }

        // Start JSON-RPC server before bootstrap so RPC is immediately available
        // even if all bootstrap peers are unreachable or slow to respond.
        let rpc_port = self.config.rpc_port;
        // The gRPC servers listen 1000 and 1001 ports above it.
        let grpc_offset = if self.config.enable_grpc_v2 {
            1001
        } else {
            1000
        };
        if rpc_port.checked_add(grpc_offset).is_none() {
            return Err(format!(
                "RPC port {} is too high: gRPC uses the port {} above it",
                rpc_port, grpc_offset
            ));
        }
        let rpc_server = self.rpc_server.clone();
        let metrics = self.metrics.clone();
        let ready_flag = self.ready.clone(); // Pass ready flag to RPC server
        let tls_cert_path = self.config.tls_cert_path.clone();
        let tls_key_path = self.config.tls_key_path.clone();
        let cors_allowed_origins = self.config.cors_allowed_origins.clone();
        let is_tls = tls_cert_path.is_some() && tls_key_path.is_some();
        let disable_tls_warning = self.config.disable_tls_warning;
        let network_for_rpc = self.network_manager.clone();
        let mining_for_rpc = self.mining_manager.clone();
        let blockchain_for_rpc = self.blockchain.clone();
        // Watch for a chain that stops growing: logged, and `/health` answers 503.
        let chain_watch = Arc::new(ChainWatch::new(
            self.blockchain.read().await.get_cached_block_number_arc(),
            now_ms(),
        ));
        tokio::spawn(watch_for_stalls(chain_watch.clone()));
        let chain_watch_for_rpc = chain_watch;

        let rpc_bind = self.config.rpc_bind;

        // Warn if RPC is bound to non-localhost without TLS
        if !rpc_bind.is_loopback() && !is_tls && !disable_tls_warning {
            warn!("RPC server bound to {}:{} without TLS. This is insecure for production. Use --tls-cert and --tls-key for HTTPS, or use --disable-tls-warning if running behind a reverse proxy.", rpc_bind, rpc_port);
        }

        // Log CORS configuration at startup
        if !cors_allowed_origins.is_empty() {
            if cors_allowed_origins.contains(&"*".to_string()) {
                info!("CORS origins: allowing all origins (development mode)");
            } else {
                info!("CORS origins: {:?}", cors_allowed_origins);
            }
        } else {
            info!("CORS origins: none allowed");
        }

        let (listener, tls_acceptor) = match bind_rpc(
            rpc_bind,
            rpc_port,
            tls_cert_path.as_deref(),
            tls_key_path.as_deref(),
        )
        .await
        {
            Ok(bound) => bound,
            Err(e) => {
                log_node_error(&self.config.data_dir, &e);
                return Err(e);
            }
        };
        tokio::spawn(start_rpc_server(
            listener,
            tls_acceptor,
            rpc_server,
            metrics,
            ready_flag,
            cors_allowed_origins,
            Some(network_for_rpc),
            Some(mining_for_rpc),
            Some(blockchain_for_rpc),
            Some(chain_watch_for_rpc),
        ));
        let scheme = if is_tls { "https" } else { "http" };
        info!(
            "JSON-RPC API starting on {}://{}",
            scheme,
            SocketAddr::new(rpc_bind, rpc_port)
        );

        // Start gRPC server (on port + 1000 for default)
        let grpc_port = rpc_port + 1000; // Default: 9546
        let rpc_server_grpc = self.rpc_server.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::rpc::grpc::start_grpc_server(grpc_port, rpc_server_grpc).await {
                warn!("gRPC server error: {}", e);
            }
        });
        info!("gRPC server starting on http://127.0.0.1:{}", grpc_port);
        info!("  Supports: HTTP/2, Binary Protobuf, Streaming");

        // Dial saved and bootstrap peers in the background, all at once. Each failed
        // try waits out the QUIC timeout, so one unreachable peer used to hold up
        // mining and the rest of startup for minutes. Starting to mine first is safe:
        // mining pauses while the node syncs from a peer whose tip has more work.
        self.dial_startup_peers(saved_addrs);

        // Periodic peer discovery (request peers from connected peers every 5 minutes)
        let network_for_discovery = self.network_manager.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            loop {
                interval.tick().await;
                let peers = network_for_discovery.get_peers().await;
                for peer_addr in peers {
                    let nm = network_for_discovery.clone();
                    tokio::spawn(async move {
                        let _ = nm.request_peers_from(peer_addr).await;
                    });
                }
            }
        });
        info!("Periodic peer discovery enabled (every 5 min)");

        // Peer persistence: save peer list to disk every 5 minutes
        let network_save = self.network_manager.clone();
        let data_dir_save = self.config.data_dir.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            loop {
                interval.tick().await;
                if let Err(e) = save_peers(&network_save, &data_dir_save).await {
                    warn!("Failed to save peers: {}", e);
                }
            }
        });

        // Note: Dedicated sync server removed - sync now uses QUIC stream type 0x02
        // Sync requests/responses flow over the main P2P QUIC connection

        // Start gRPC v2 server (on port + 1001 for default) - only if explicitly enabled
        if self.config.enable_grpc_v2 {
            let grpc_v2_port = rpc_port + 1001; // Default: 9547
            let blockchain_v2 = self.blockchain.clone();
            let mm_v2 = Some(self.mining_manager.clone());
            let nm_v2 = Some(self.network_manager.clone());
            let chain_id_v2 = self.config.chain_id;
            let auth_v2 = self.rpc_server.clone();
            warn!(
                "Starting experimental gRPC v2 server on port {}",
                grpc_v2_port
            );
            tokio::spawn(async move {
                if let Err(e) = crate::rpc::v2::start_grpc_v2_server(
                    grpc_v2_port,
                    auth_v2,
                    blockchain_v2,
                    mm_v2,
                    nm_v2,
                    chain_id_v2,
                )
                .await
                {
                    warn!("gRPC v2 server error: {}", e);
                }
            });
            info!(
                "gRPC v2 server listening on http://127.0.0.1:{}",
                grpc_v2_port
            );
        }

        if self.metrics.is_some() {
            info!(
                "Metrics endpoint will be available at {}/metrics",
                self.config.rpc_url()
            );
        }

        // Show configured chain ID for clarity (helps debug MetaMask mismatches)
        info!(
            "Chain ID: {} (eth_chainId: 0x{:x})",
            self.config.chain_id, self.config.chain_id
        );

        // Start mining (if enabled)
        if self.config.enable_mining {
            if self.config.single_stream {
                info!("Starting single-stream mining (Stream A only)...");
                info!("  This mode reduces CPU usage by ~66%");
                info!("  Stream A: 10s blocks, 10,000 txs, 50 IDAG reward");
            } else {
                info!("Starting BraidCore mining...");
                info!("  Stream A: 10s blocks, 10,000 txs, 50 IDAG reward");
                info!(
                    "  Stream B: {}s blocks, 5,000 txs, 25 IDAG reward",
                    pow::STREAM_B_TARGET_TIME
                );
            }

            let mining_manager = self.mining_manager.clone();
            let single_stream = self.config.single_stream;

            // A node with peers gets a moment to connect and find out whether it is
            // behind before it mines, so a fresh node does not start its own branch
            // from genesis. A sync that starts keeps mining paused beyond this.
            if !self.config.bootstrap_peers.is_empty() {
                info!(
                    "Mining waits {}s for a first sync with the configured peers",
                    crate::mining::STARTUP_SYNC_HOLD.as_secs()
                );
                mining_manager.hold_mining_for(crate::mining::STARTUP_SYNC_HOLD);
            }

            tokio::spawn(async move {
                if single_stream {
                    mining_manager.start_mining_single_stream().await;
                } else {
                    mining_manager.start_mining_streams(true, true).await;
                }
            });
        } else {
            info!("Mining disabled (RPC-only mode)");
        }

        self.tend_pools();
        self.sync_with_peers();

        // Blocks this node mines are broadcast by the miner when they commit
        // (`mining::process_blocks`); blocks from peers are relayed as they arrive.

        // Stats reporting loop (disabled for minimal/testing nodes)
        if self.config.enable_mining {
            let blockchain_stats = self.blockchain.clone();
            let network_stats = self.network_manager.clone();
            let miner_address = self.config.miner_address;
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
                loop {
                    interval.tick().await;
                    let blockchain = blockchain_stats.read().await;
                    let latest_num = blockchain.latest_block_number();
                    let tx_cnt = blockchain.transaction_count();
                    let miner_balance = blockchain.get_balance(miner_address);
                    let peer_count = network_stats.peer_count();
                    info!("Stats:");
                    info!("  Blocks: {}", latest_num + 1);
                    info!("  Transactions: {}", tx_cnt);
                    info!(
                        "  Miner Balance: {} IDAG",
                        miner_balance / 1_000_000_000_000_000_000
                    );
                    info!("  Connected Peers: {}", peer_count);
                }
            });
        }

        // Mark node as ready - initialization complete!
        *self.ready.write().await = true;
        info!("Node initialization complete - ready to accept RPC requests");

        Ok(())
    }

    /// Get mining manager reference
    pub fn mining_manager(&self) -> Arc<MiningManager> {
        self.mining_manager.clone()
    }

    /// Get blockchain reference
    pub fn blockchain(&self) -> Arc<RwLock<Blockchain>> {
        self.blockchain.clone()
    }

    /// Get network manager reference
    pub fn network_manager(&self) -> Arc<NetworkManager> {
        self.network_manager.clone()
    }

    /// Connect to a peer and trigger sync
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<(), String> {
        dial_peer(&self.network_manager, &self.active_catchup_peers, addr).await
    }

    /// Dial the saved peers once and the bootstrap peers up to three times each,
    /// all at the same time, in a background task. Bootstrap peers that are also
    /// saved are dialled once, so two connections to one peer never race. A
    /// bootstrap peer that fails all three is left to the sync task's redial.
    fn dial_startup_peers(&self, saved: Vec<SocketAddr>) {
        let mut bootstrap: Vec<SocketAddr> = Vec::new();
        for peer in &self.config.bootstrap_peers {
            match crate::network::parse_peer(peer) {
                Ok((addr, _)) if !bootstrap.contains(&addr) => bootstrap.push(addr),
                Ok(_) => {}
                Err(e) => warn!("Invalid bootstrap peer address '{}': {}", peer, e),
            }
        }
        let saved: Vec<SocketAddr> = saved
            .into_iter()
            .filter(|addr| !bootstrap.contains(addr))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if saved.is_empty() && bootstrap.is_empty() {
            return;
        }
        if !saved.is_empty() {
            info!("Loaded {} saved peer(s), reconnecting...", saved.len());
        }
        if !bootstrap.is_empty() {
            info!("Connecting to {} bootstrap peers...", bootstrap.len());
        }

        let network_manager = self.network_manager.clone();
        let catchup = self.active_catchup_peers.clone();
        tokio::spawn(async move {
            let saved_dials = saved.into_iter().map(|addr| {
                let (nm, catchup) = (network_manager.clone(), catchup.clone());
                async move {
                    if let Err(e) = dial_peer(&nm, &catchup, addr).await {
                        warn!("  Reconnect {}: {}", addr, e);
                    }
                }
            });
            let bootstrap_dials = bootstrap.iter().map(|&addr| {
                let (nm, catchup) = (network_manager.clone(), catchup.clone());
                async move {
                    for attempt in 1..=3 {
                        match dial_peer(&nm, &catchup, addr).await {
                            Ok(()) => {
                                info!(
                                    "Connected to bootstrap peer: {} (attempt {})",
                                    addr, attempt
                                );
                                return true;
                            }
                            Err(e) => {
                                warn!(
                                    "Bootstrap peer {} attempt {}/3 failed: {}",
                                    addr, attempt, e
                                );
                                if attempt < 3 {
                                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                                }
                            }
                        }
                    }
                    // A configured peer may just be restarting, or still holding our
                    // last connection until it times out. Keep redialling it.
                    catchup.write().await.insert(addr);
                    error!(
                        "Failed to connect to bootstrap peer {} after 3 attempts; redialling it every 16 s",
                        addr
                    );
                    false
                }
            });
            let (_, results) = tokio::join!(
                futures::future::join_all(saved_dials),
                futures::future::join_all(bootstrap_dials)
            );
            if !bootstrap.is_empty() {
                let connected = results.iter().filter(|ok| **ok).count();
                if connected == 0 {
                    warn!("WARNING: Could not connect to any bootstrap peers. Node is isolated.");
                } else {
                    info!(
                        "Connected to {}/{} bootstrap peers",
                        connected,
                        bootstrap.len()
                    );
                }
            }
        });
    }

    /// Sync from peers (D3b-5). Every 2 s it syncs from the peers asked for (one
    /// sent a block whose parents this node lacks, or was just dialled); every 16 s
    /// from every connected peer, inbound and discovered ones included, it closes
    /// connections that lost their gossip stream, and it redials dialled peers
    /// whose connection dropped. A sync only downloads when
    /// the peer's tip claims more work (`SyncClient::full_sync_quic`). One round
    /// runs at a time, its peers one after another (`start_sync_round`); peers asked
    /// for meanwhile wait for the next round.
    fn sync_with_peers(&self) {
        let blockchain = self.blockchain.clone();
        let mining_manager = self.mining_manager.clone();
        let network_manager = self.network_manager.clone();
        let dialled = self.active_catchup_peers.clone();
        let syncing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let redialling: Arc<RwLock<HashSet<SocketAddr>>> = Arc::new(RwLock::new(HashSet::new()));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(2));
            let mut round: u64 = 0;
            // Connected peers seen without a gossip stream on the last check.
            let mut gossip_missing: HashSet<SocketAddr> = HashSet::new();
            // Peers to sync with once the running round ends.
            let mut pending: Vec<SocketAddr> = Vec::new();
            loop {
                interval.tick().await;
                round += 1;
                let mut peers = network_manager.take_sync_wanted().await;
                if round % 8 == 0 {
                    // A peer whose gossip stream was lost is disconnected here and
                    // redialled below, or by the peer if it dialled.
                    network_manager
                        .close_connections_without_gossip(&mut gossip_missing)
                        .await;
                    peers.extend(network_manager.get_peers().await);
                    for addr in dialled.read().await.iter().copied().collect::<Vec<_>>() {
                        // A dial to a dead peer takes several seconds, so it runs on
                        // its own task and never holds up syncs with live peers.
                        if network_manager.get_peer_connection(addr).await.is_none()
                            && redialling.write().await.insert(addr)
                        {
                            debug!("Redialling {}", addr);
                            let (network_manager, redialling) =
                                (network_manager.clone(), redialling.clone());
                            tokio::spawn(async move {
                                let _ = network_manager.connect_peer(addr).await;
                                redialling.write().await.remove(&addr);
                            });
                        }
                    }
                }
                for addr in peers {
                    if !pending.contains(&addr) {
                        pending.push(addr);
                    }
                }
                let (chain, mining, network) = (
                    blockchain.clone(),
                    mining_manager.clone(),
                    network_manager.clone(),
                );
                let started = start_sync_round(&syncing, pending.clone(), move |addr| {
                    let (chain, mining, network) = (chain.clone(), mining.clone(), network.clone());
                    async move { sync_with_peer(addr, &chain, &mining, &network).await }
                });
                if started {
                    pending.clear();
                }
            }
        });
    }

    /// Wait until the database fails, and return the error. The node cannot go on
    /// from there: it has to stop and open the database again.
    pub async fn database_failed(&self) -> String {
        let database = self.blockchain.read().await.database();
        match database {
            Some(database) => database.failed().await,
            None => std::future::pending().await,
        }
    }

    /// Shutdown the node gracefully
    pub async fn shutdown(&self) -> Result<(), String> {
        info!("Shutting down node gracefully...");

        // 1. Stop mining
        info!("  Stopping mining...");
        self.mining_manager.stop_mining().await;

        // 2. Wait a bit for current operations to complete
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

        // 3. Close peer connections
        info!("  Closing peer connections...");
        self.network_manager.shutdown().await;

        // 4. Flush database writes
        info!("  Flushing database...");
        {
            let blockchain = self.blockchain.read().await;
            if let Err(e) = blockchain.flush_database() {
                warn!("Failed to flush database: {}", e);
            }
        }

        // 5. Notify shutdown
        self.shutdown_signal.notify_waiters();

        info!("Node shutdown complete");
        Ok(())
    }
}

/// Peer-exchange dials run at once (`connect_peer`).
const PEER_DIALS_AT_ONCE: usize = 4;

/// Raw transaction submissions allowed per IP per minute by default, and the
/// smallest burst allowance.
const TX_SUBMIT_PER_MINUTE: u32 = 100;
const TX_SUBMIT_BURST: u32 = 20;

/// Burst allowance for a submission limit of `per_minute`: one second's worth,
/// and never below `TX_SUBMIT_BURST`.
fn tx_submit_burst(per_minute: u32) -> u32 {
    TX_SUBMIT_BURST.max(per_minute / 60)
}
/// Largest JSON-RPC request body accepted (large contract deployments fit).
const RPC_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Total time a client gets to send its headers, and then its body.
const RPC_HEADER_DEADLINE_SECS: u64 = 10;
const RPC_BODY_DEADLINE_SECS: u64 = 30;
/// Total time a client gets to take its reply (10 MiB at most).
const RPC_REPLY_DEADLINE_SECS: u64 = 60;
/// Open RPC connections at once; further connections are closed on accept.
const RPC_MAX_CONNECTIONS: usize = 256;
/// Open RPC connections from one address, where an IPv6 /64 counts as one address.
/// Loopback and the trusted proxy are not counted: a reverse proxy brings every
/// visitor's connections from its own address, and limits each visitor itself.
const RPC_MAX_CONNECTIONS_PER_IP: usize = 16;
/// Body limit and deadline for a request without the API key. Such a caller can only
/// use the public read methods, and a full batch of those is about 13 KB.
const RPC_PUBLIC_MAX_BODY_BYTES: usize = 64 * 1024;
const RPC_PUBLIC_BODY_DEADLINE_SECS: u64 = 10;
/// For a request with an API key from an address over its rate limit.
const TOO_MANY_REQUESTS: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Open RPC connections per client address, for `RPC_MAX_CONNECTIONS_PER_IP`.
#[derive(Default)]
struct RpcIpSlots {
    /// `--rpc-trusted-proxy`: a proxy in front of a container is not on loopback.
    trusted_proxy: Option<std::net::IpAddr>,
    open: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

/// One connection's place in `RpcIpSlots`, given back when it is dropped.
struct RpcIpSlot {
    slots: Arc<RpcIpSlots>,
    key: std::net::IpAddr,
}

impl RpcIpSlots {
    /// The address a connection counts against: IPv4 as it is (also when mapped into
    /// IPv6), IPv6 by its /64. None for loopback, which is not counted.
    fn key(ip: std::net::IpAddr) -> Option<std::net::IpAddr> {
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return None;
        }
        Some(match ip {
            std::net::IpAddr::V6(v6) => {
                let s = v6.segments();
                std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into()
            }
            v4 => v4,
        })
    }

    /// A place for one more connection from `ip`: `Ok(None)` when the address is not
    /// counted, `Err(())` when it already has `RPC_MAX_CONNECTIONS_PER_IP` open.
    fn take(self: &Arc<Self>, ip: std::net::IpAddr) -> Result<Option<RpcIpSlot>, ()> {
        if self.trusted_proxy == Some(ip.to_canonical()) {
            return Ok(None);
        }
        let Some(key) = Self::key(ip) else {
            return Ok(None);
        };
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let count = open.entry(key).or_insert(0);
        if *count >= RPC_MAX_CONNECTIONS_PER_IP {
            return Err(());
        }
        *count += 1;
        Ok(Some(RpcIpSlot {
            slots: self.clone(),
            key,
        }))
    }
}

impl Drop for RpcIpSlot {
    fn drop(&mut self) {
        let mut open = self.slots.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = open.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// Whether a Host header value names this machine: `localhost` or a loopback address,
/// with or without a port. A server bound to loopback answers only these, so a web page
/// cannot reach it through a DNS name that resolves to 127.0.0.1.
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, port)) if port.is_empty() || port.starts_with(':') => addr,
            _ => return false,
        }
    } else {
        host.rsplit_once(':').map_or(host, |(name, _)| name)
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The values of every header called `wanted` (any case) in a request's header block.
fn header_values<'a>(headers: &'a str, wanted: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    headers.lines().skip(1).filter_map(move |line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case(wanted).then_some(value)
    })
}

/// Whether a Content-Type header value is JSON, with or without parameters such as
/// `charset`.
fn is_json_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

/// Where the headers end: just after the first blank line. A later blank line is
/// part of the body.
fn http_header_end(received: &[u8]) -> Option<usize> {
    (0..received.len()).find_map(|i| {
        let rest = &received[i..];
        if rest.starts_with(b"\r\n\r\n") {
            Some(i + 4)
        } else if rest.starts_with(b"\n\n") {
            Some(i + 2)
        } else {
            None
        }
    })
}

/// Send a reply, giving up on a client that does not read it in time. The
/// connection closes after it either way.
async fn send_reply<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, reply: &[u8]) {
    use tokio::io::AsyncWriteExt;
    let send = async {
        stream.write_all(reply).await?;
        // TLS may still hold the end of the reply.
        stream.flush().await
    };
    let limit = std::time::Duration::from_secs(RPC_REPLY_DEADLINE_SECS);
    match tokio::time::timeout(limit, send).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => debug!("RPC reply not sent: {}", e),
        Err(_) => debug!("RPC reply not read within {}s", RPC_REPLY_DEADLINE_SECS),
    }
}

/// Refuse a request whose body has not been read. Closing with bytes unread resets
/// the connection, and the client can lose the reply. So only the sending side closes
/// first, and what still arrives is thrown away for as long as a body may take.
async fn refuse<S>(stream: &mut S, reply: &[u8])
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    send_reply(stream, reply).await;
    let discard = async {
        let mut chunk = [0u8; 8192];
        if stream.shutdown().await.is_ok() {
            while matches!(stream.read(&mut chunk).await, Ok(1..)) {}
        }
    };
    let limit = std::time::Duration::from_secs(RPC_PUBLIC_BODY_DEADLINE_SECS);
    let _ = tokio::time::timeout(limit, discard).await;
}

/// Connect to a peer and ask the sync task to check its tip soon (D3b-5).
/// Dialled peers are redialled when their connection drops.
async fn dial_peer(
    network_manager: &Arc<NetworkManager>,
    catchup_peers: &Arc<tokio::sync::RwLock<HashSet<SocketAddr>>>,
    addr: SocketAddr,
) -> Result<(), String> {
    network_manager
        .connect_peer(addr)
        .await
        .map_err(|e| e.to_string())?;
    catchup_peers.write().await.insert(addr);
    network_manager.request_sync(addr).await;
    Ok(())
}

/// One locator sync with a connected peer (D3b-5). A peer whose QUIC connection
/// is not known yet is skipped; the next round tries again.
/// Start a sync round with `peers`, one after another, unless a round is running
/// (`running`). Returns whether it started. Sessions with two peers at once used to
/// download the same pages and check the same blocks, Argon2d included. A peer
/// with nothing new ends its session at once, and so does every peer after one
/// that brought this node up to date, since this node then holds their tips.
/// A session that adds no block for `SYNC_STALL`, waiting for a page included,
/// ends, so a slow peer holds up the round for at most that long.
fn start_sync_round<F, Fut>(
    running: &Arc<std::sync::atomic::AtomicBool>,
    peers: Vec<SocketAddr>,
    sync: F,
) -> bool
where
    F: Fn(SocketAddr) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    use std::sync::atomic::Ordering;
    if peers.is_empty() || running.swap(true, Ordering::AcqRel) {
        return false;
    }
    let running = running.clone();
    tokio::spawn(async move {
        // Ends the round even if a session panics.
        let _round = scopeguard::guard((), |_| running.store(false, Ordering::Release));
        for addr in peers {
            sync(addr).await;
        }
    });
    true
}

async fn sync_with_peer(
    addr: SocketAddr,
    blockchain: &Arc<RwLock<Blockchain>>,
    mining_manager: &Arc<MiningManager>,
    network_manager: &Arc<NetworkManager>,
) {
    let Some(connection) = network_manager.get_peer_connection(addr).await else {
        return;
    };
    match crate::network::sync::SyncClient::full_sync_quic(
        &connection,
        network_manager.sends_keys_once(addr).await,
        blockchain.clone(),
        Some(mining_manager.clone()),
    )
    .await
    {
        Ok(0) => {}
        Ok(added) => info!("Synced {} blocks from {}", added, addr),
        Err(e) => match e.downcast_ref::<crate::network::sync::SyncBlockRefused>() {
            // N-7: a peer that sends a bad block during sync is penalised, as on gossip.
            Some(refused) => {
                let banned = network_manager
                    .penalize_sync_peer(addr, &refused.error)
                    .await;
                warn!(
                    "Sync with {} stopped: {}{}",
                    addr,
                    refused,
                    if banned { "; peer banned" } else { "" }
                );
            }
            None => warn!("Sync with {} failed: {}", addr, e),
        },
    }
}

/// Refuse to serve an unauthenticated RPC on a non-loopback address: every
/// method, including key export, would be open to anyone who can reach it.
fn check_rpc_exposure(rpc_bind: std::net::IpAddr, rpc_no_auth: bool) -> Result<(), String> {
    if rpc_no_auth && !rpc_bind.is_loopback() {
        return Err(format!(
            "Refusing to start: --rpc-no-auth with --rpc-bind {} would expose every RPC method \
             without authentication. Use a loopback bind address or remove --rpc-no-auth.",
            rpc_bind
        ));
    }
    Ok(())
}

/// How long the chain may go without a new block before the node calls itself
/// stalled. Both streams normally add blocks every few seconds.
const STALL_AFTER: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// How often the watchdog looks, and how often it repeats its error while stalled.
const STALL_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
const STALL_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Notices when the chain stops growing. On 2026-12-09 both testnet nodes stopped
/// adding blocks while their RPC, logs and miners kept running, and nothing said
/// so for 21 hours. Reads the lock-free block number, so a stuck chain lock
/// cannot stop it.
pub struct ChainWatch {
    number: Arc<std::sync::atomic::AtomicU64>,
    /// Block number last seen, and when it last changed (ms since the epoch).
    seen: std::sync::atomic::AtomicU64,
    changed_ms: std::sync::atomic::AtomicU64,
}

impl ChainWatch {
    /// Watch `number` (`Blockchain::get_cached_block_number_arc`), counting from now.
    pub fn new(number: Arc<std::sync::atomic::AtomicU64>, now_ms: u64) -> Self {
        let seen = number.load(std::sync::atomic::Ordering::Acquire);
        Self {
            number,
            seen: std::sync::atomic::AtomicU64::new(seen),
            changed_ms: std::sync::atomic::AtomicU64::new(now_ms),
        }
    }

    /// How long the chain has gone without a new block, `None` while that is
    /// under `STALL_AFTER`.
    pub fn stalled_for(&self, now_ms: u64) -> Option<std::time::Duration> {
        use std::sync::atomic::Ordering;
        let number = self.number.load(Ordering::Acquire);
        if self.seen.swap(number, Ordering::AcqRel) != number {
            self.changed_ms.store(now_ms, Ordering::Release);
            return None;
        }
        let idle = std::time::Duration::from_millis(
            now_ms.saturating_sub(self.changed_ms.load(Ordering::Acquire)),
        );
        (idle >= STALL_AFTER).then_some(idle)
    }
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Log an error while the chain is stalled: when it starts, then every
/// `STALL_LOG_EVERY`, and once when blocks come again.
async fn watch_for_stalls(watch: Arc<ChainWatch>) {
    let mut interval = tokio::time::interval(STALL_CHECK_EVERY);
    let mut last_logged: Option<std::time::Duration> = None;
    loop {
        interval.tick().await;
        match (watch.stalled_for(now_ms()), last_logged) {
            (Some(idle), last) if last.is_none_or(|l| idle >= l + STALL_LOG_EVERY) => {
                error!(
                    minutes = idle.as_secs() / 60,
                    block = watch.number.load(std::sync::atomic::Ordering::Acquire),
                    "Chain stalled: no new block for {} minutes",
                    idle.as_secs() / 60
                );
                last_logged = Some(idle);
            }
            (None, Some(_)) => {
                warn!("Chain moving again: a new block arrived after a stall");
                last_logged = None;
            }
            _ => {}
        }
    }
}

/// Append a dated line to `node.err` in the data directory, and log it.
fn log_node_error(data_dir: &str, msg: &str) {
    use std::io::Write;
    let now = time::OffsetDateTime::now_utc();
    let datetime = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let error_msg = format!("[{}] {}", datetime, msg);
    error!("{}", error_msg);

    let log_path = std::path::PathBuf::from(data_dir).join("node.err");
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(mut file) => {
            if let Err(e) = writeln!(file, "{}", error_msg) {
                error!("Failed to write to error log: {}", e);
            }
        }
        Err(e) => error!("Failed to open error log {}: {}", log_path.display(), e),
    }
}

/// Listen on the JSON-RPC port and load its TLS files. Either failing stops the node.
/// Clients use the configured port, so the node never moves to another one: whatever
/// holds this port (an older node, say) would answer them in its place.
async fn bind_rpc(
    rpc_bind: std::net::IpAddr,
    port: u16,
    tls_cert_path: Option<&str>,
    tls_key_path: Option<&str>,
) -> Result<(tokio::net::TcpListener, Option<tokio_rustls::TlsAcceptor>), String> {
    let addr = SocketAddr::new(rpc_bind, port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Cannot listen for JSON-RPC on {}: {}", addr, e))?;

    let (Some(cert_path), Some(key_path)) = (tls_cert_path, tls_key_path) else {
        return Ok((listener, None));
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::BufReader;

    let cert_file = std::fs::File::open(cert_path)
        .map_err(|e| format!("Failed to open TLS certificate file {}: {}", cert_path, e))?;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut BufReader::new(cert_file))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("Failed to parse TLS certificate: {}", e))?;
    let key_file = std::fs::File::open(key_path)
        .map_err(|e| format!("Failed to open TLS private key file {}: {}", key_path, e))?;
    let key = PrivatePkcs8KeyDer::from_pem_reader(&mut BufReader::new(key_file))
        .map(PrivateKeyDer::Pkcs8)
        .map_err(|e| format!("Failed to parse TLS private key: {}", e))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Failed to create TLS config: {}", e))?;
    info!("TLS enabled for RPC server");
    Ok((
        listener,
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))),
    ))
}

/// The next connection `accept` returns. After an error it waits a second before it
/// tries again: with no file handles left, every try fails at once, and the loop
/// filled a core and the log. A client that hung up first costs no wait.
async fn accept_next<T, F>(mut accept: impl FnMut() -> F) -> T
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};
    loop {
        match accept().await {
            Ok(connection) => return connection,
            Err(e) => {
                warn!("Error accepting connection: {}", e);
                if !matches!(e.kind(), ConnectionAborted | ConnectionReset) {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }
}

/// Serve JSON-RPC over HTTP on a listener `bind_rpc` opened.
#[allow(clippy::too_many_arguments)]
async fn start_rpc_server(
    listener: tokio::net::TcpListener,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    rpc_server: Arc<crate::rpc::RpcServer>,
    metrics: Option<crate::metrics::MetricsHandle>,
    ready: Arc<tokio::sync::RwLock<bool>>, // Ready flag for startup sequencing
    cors_allowed_origins: Vec<String>,
    network_manager: Option<Arc<NetworkManager>>,
    mining_manager: Option<Arc<MiningManager>>,
    blockchain: Option<Arc<RwLock<Blockchain>>>,
    chain_watch: Option<Arc<ChainWatch>>,
) {
    // Update scheme based on TLS status
    let scheme = if tls_acceptor.is_some() {
        "https"
    } else {
        "http"
    };
    match listener.local_addr() {
        Ok(addr) => info!("JSON-RPC server ready on {}://{}", scheme, addr),
        Err(_) => info!("JSON-RPC server ready ({})", scheme),
    }

    // Log CORS configuration
    if !cors_allowed_origins.is_empty() {
        if cors_allowed_origins.contains(&"*".to_string()) {
            info!("CORS enabled: allowing all origins (development mode)");
        } else {
            info!("CORS enabled for origins: {:?}", cors_allowed_origins);
        }
    } else {
        info!("CORS disabled: no origins allowed");
    }

    // Clone CORS allowed origins for use in request handler
    let cors_allowed_origins_clone = cors_allowed_origins.clone();
    let connection_slots = Arc::new(tokio::sync::Semaphore::new(RPC_MAX_CONNECTIONS));
    let ip_slots = Arc::new(RpcIpSlots {
        trusted_proxy: rpc_server.trusted_proxy(),
        ..Default::default()
    });
    // On loopback, only requests naming this machine in Host are answered.
    let loopback_only = listener
        .local_addr()
        .is_ok_and(|addr| addr.ip().is_loopback());

    loop {
        // Accept TCP connection
        let (tcp_stream, peer_addr) = accept_next(|| listener.accept()).await;

        // Cap open connections per address, and in all, so slow or idle clients cannot
        // exhaust memory and sockets.
        let ip_slot = match ip_slots.take(peer_addr.ip()) {
            Ok(slot) => slot,
            Err(()) => {
                warn!(
                    "RPC connection limit per address ({}) reached, dropping connection from {}",
                    RPC_MAX_CONNECTIONS_PER_IP, peer_addr
                );
                drop(tcp_stream);
                continue;
            }
        };
        let connection_slot = match connection_slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                warn!(
                    "RPC connection limit ({}) reached, dropping connection from {}",
                    RPC_MAX_CONNECTIONS, peer_addr
                );
                drop(tcp_stream);
                continue;
            }
        };

        // Clone necessary data for the spawned task
        let rpc_server_clone = rpc_server.clone();
        let metrics_clone = metrics.clone();
        let ready_clone = ready.clone();
        let chain_watch_clone = chain_watch.clone();
        let tls_acceptor_clone = tls_acceptor.clone();
        let cors_allowed_origins_inner = cors_allowed_origins_clone.clone();
        let network_manager_clone = network_manager.clone();
        let mining_manager_clone = mining_manager.clone();
        let blockchain_clone = blockchain.clone();

        tokio::spawn(async move {
            // Held until this connection's task ends, then the slots are released.
            let _connection_slot = connection_slot;
            let _ip_slot = ip_slot;
            // Wrap with TLS if enabled, otherwise use plain TCP
            use std::pin::Pin;
            use std::task::{Context, Poll};
            use tokio::io::ReadBuf;
            use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

            // Define an enum to hold either a plain TCP stream or TLS stream
            enum Stream {
                Plain(tokio::net::TcpStream),
                Tls(tokio_rustls::server::TlsStream<tokio::net::TcpStream>),
            }

            impl AsyncRead for Stream {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<std::io::Result<()>> {
                    match self.get_mut() {
                        Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
                        Stream::Tls(s) => Pin::new(s).poll_read(cx, buf),
                    }
                }
            }

            impl AsyncWrite for Stream {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<std::io::Result<usize>> {
                    match self.get_mut() {
                        Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
                        Stream::Tls(s) => Pin::new(s).poll_write(cx, buf),
                    }
                }

                fn poll_flush(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    match self.get_mut() {
                        Stream::Plain(s) => Pin::new(s).poll_flush(cx),
                        Stream::Tls(s) => Pin::new(s).poll_flush(cx),
                    }
                }

                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    match self.get_mut() {
                        Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
                        Stream::Tls(s) => Pin::new(s).poll_shutdown(cx),
                    }
                }
            }

            let mut stream = if let Some(acceptor) = tls_acceptor_clone {
                // TLS enabled - perform TLS handshake
                let limit = std::time::Duration::from_secs(RPC_HEADER_DEADLINE_SECS);
                match tokio::time::timeout(limit, acceptor.accept(tcp_stream)).await {
                    Ok(Ok(tls_stream)) => Stream::Tls(tls_stream),
                    Ok(Err(e)) => {
                        warn!("TLS handshake failed from {}: {}", peer_addr, e);
                        return;
                    }
                    Err(_) => {
                        warn!("TLS handshake from {} took too long", peer_addr);
                        return;
                    }
                }
            } else {
                // Plain TCP
                Stream::Plain(tcp_stream)
            };

            // Body buffer. It grows as the body arrives, so a large Content-Length
            // costs nothing until the bytes come.
            let mut buffer: Vec<u8> = Vec::new();

            // Read HTTP headers efficiently (read in chunks, not byte-by-byte).
            // One deadline covers all header reads, so a client trickling bytes cannot
            // hold the connection open indefinitely.
            let header_deadline = tokio::time::Instant::now()
                + tokio::time::Duration::from_secs(RPC_HEADER_DEADLINE_SECS);
            let mut header_buffer = vec![0u8; 8192];
            let mut total_read = 0;
            let mut header_end = 0;
            let mut headers_complete = false;

            // Read headers in chunks until we find the empty line separator
            while total_read < header_buffer.len() - 4 {
                let chunk_size = (header_buffer.len() - total_read).min(512); // Read 512 bytes at a time
                let read_future =
                    stream.read(&mut header_buffer[total_read..total_read + chunk_size]);
                match tokio::time::timeout_at(header_deadline, read_future).await {
                    Ok(Ok(0)) => {
                        // Connection closed
                        return;
                    }
                    Ok(Ok(n)) => {
                        total_read += n;
                        if let Some(end) = http_header_end(&header_buffer[..total_read]) {
                            header_end = end;
                            headers_complete = true;
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        warn!("Error reading HTTP headers: {}", e);
                        return;
                    }
                    Err(_) => {
                        warn!(
                            "HTTP header read timeout ({}s) exceeded from {}",
                            RPC_HEADER_DEADLINE_SECS, peer_addr
                        );
                        return;
                    }
                }
            }

            if !headers_complete {
                warn!("Incomplete HTTP headers received (no separator found)");
                return;
            }

            // Parse headers to find Content-Length
            let header_str = match String::from_utf8(header_buffer[..header_end].to_vec()) {
                Ok(s) => s,
                Err(_) => {
                    warn!("Invalid UTF-8 in HTTP headers");
                    return;
                }
            };

            // Log incoming request (first line only)
            if let Some(first_line) = header_str.lines().next() {
                debug!("[HTTP] Incoming request: {}", first_line);
            }

            // Extract Content-Length from headers
            // Header names are case-insensitive (RFC 7230 section 3.2). Reject
            // conflicting duplicates and unparsable values instead of guessing:
            // ambiguous framing is a request-smuggling primitive. Bodies are read
            // by Content-Length only, so a request with Transfer-Encoding (a
            // chunked body) is refused rather than read as the wrong bytes.
            let mut content_length: Option<usize> = None;
            for line in header_str.lines() {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                    warn!("Transfer-Encoding header from {}", peer_addr);
                    refuse(&mut stream, b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                }
                if !name.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                let Ok(parsed) = value.trim().parse::<usize>() else {
                    warn!("Invalid Content-Length header from {}", peer_addr);
                    refuse(&mut stream, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                };
                match content_length {
                    Some(existing) if existing != parsed => {
                        warn!("Conflicting Content-Length headers from {}", peer_addr);
                        refuse(&mut stream, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        return;
                    }
                    Some(_) => {}
                    None => content_length = Some(parsed),
                }
            }

            let method = header_str.split(' ').next().unwrap_or("");

            // A server bound to loopback answers only requests that name this machine.
            // A browser always sends Host, so a page using a DNS name that points here
            // is refused; a client that sends no Host at all is not a browser.
            if loopback_only && !header_values(&header_str, "host").all(is_loopback_host) {
                warn!("RPC request from {} names another host", peer_addr);
                refuse(
                    &mut stream,
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return;
            }

            // JSON-RPC is a POST with a JSON body. A browser sends a cross-site POST
            // without asking first only when it is form or plain text, so those are
            // refused before the body is read.
            if method == "POST"
                && !header_values(&header_str, "content-type").any(is_json_content_type)
            {
                refuse(&mut stream, b"HTTP/1.1 415 Unsupported Media Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return;
            }
            if !matches!(method, "POST" | "GET" | "OPTIONS") {
                refuse(&mut stream, b"HTTP/1.1 405 Method Not Allowed\r\nAllow: POST, GET, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return;
            }

            // Extract X-API-Key header if present
            let api_key = header_str.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("x-api-key")
                    .then(|| value.trim().to_string())
            });
            let client_ip = rpc_server_clone.client_ip(
                peer_addr.ip(),
                header_str.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("x-real-ip").then(|| value.trim())
                }),
            );
            // Only a POST has a body, and `/metrics` checks the key itself.
            let key_check = if method == "POST" {
                rpc_server_clone
                    .check_key(api_key.as_deref(), client_ip)
                    .await
            } else {
                Some(false)
            };
            // Without the API key, only the small public reads are possible, so the
            // body limit and its deadline are smaller.
            let (max_body, body_deadline) = if key_check == Some(true) {
                (RPC_MAX_BODY_BYTES, RPC_BODY_DEADLINE_SECS)
            } else {
                (RPC_PUBLIC_MAX_BODY_BYTES, RPC_PUBLIC_BODY_DEADLINE_SECS)
            };

            // Extract Origin header for CORS validation
            let request_origin = header_str.lines().find_map(|line| {
                if line.to_lowercase().starts_with("origin:") {
                    line.splitn(2, ':').nth(1).map(|o| o.trim().to_string())
                } else {
                    None
                }
            });

            // Helper function to check if origin is allowed and return the appropriate CORS
            // headers. The allowed origin is echoed back, so `Vary: Origin` tells caches
            // the response differs per origin (audit SEC-13).
            let check_cors_origin = |origin: &str, allowed: &[String]| -> Option<String> {
                // The origin is echoed, so it may not carry line breaks.
                if allowed.is_empty() || origin.chars().any(char::is_control) {
                    return None;
                }
                // Allow all origins if "*" is in the list, else only listed ones
                if allowed.contains(&"*".to_string()) || allowed.contains(&origin.to_string()) {
                    return Some(format!(
                        "Access-Control-Allow-Origin: {}\r\nVary: Origin",
                        origin
                    ));
                }
                None
            };

            // Build CORS headers for this request
            let cors_allow_origin = request_origin
                .as_ref()
                .and_then(|origin| check_cors_origin(origin, &cors_allowed_origins_inner));

            // Read the body by Content-Length. OPTIONS and GET are answered without one.
            let body: &[u8] = if method != "POST" {
                &[]
            } else if let Some(len) = content_length {
                if len > max_body && key_check.is_none() {
                    refuse(&mut stream, TOO_MANY_REQUESTS).await;
                    return;
                }
                if len > max_body {
                    warn!(
                        "Content-Length {} exceeds limit {} from {}",
                        len, max_body, peer_addr
                    );
                    refuse(&mut stream, b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                }

                // Body bytes that came in with the headers.
                let body_in_headers = total_read.saturating_sub(header_end).min(len);
                buffer.extend_from_slice(&header_buffer[header_end..header_end + body_in_headers]);

                // Read the rest as it arrives, within one deadline, so a slow or
                // stalled client cannot hold the connection.
                if buffer.len() < len {
                    let read_future = async {
                        let mut chunk = [0u8; 8192];
                        while buffer.len() < len {
                            let want = (len - buffer.len()).min(chunk.len());
                            match stream.read(&mut chunk[..want]).await {
                                Ok(0) => {
                                    warn!(
                                        "Connection closed early: expected {} bytes, got {}",
                                        len,
                                        buffer.len()
                                    );
                                    return Err("Connection closed early");
                                }
                                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                                Err(e) => {
                                    warn!("Error reading request body: {}", e);
                                    return Err("Read error");
                                }
                            }
                        }
                        Ok(())
                    };
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(body_deadline),
                        read_future,
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            warn!("Failed to read complete request body");
                            return;
                        }
                        Err(_) => {
                            warn!(
                                "Timeout reading request body ({}s limit exceeded)",
                                body_deadline
                            );
                            return;
                        }
                    }
                }
                &buffer
            } else {
                // No Content-Length: per HTTP/1.1 the request has no body beyond what
                // arrived with the headers.
                &header_buffer[header_end..total_read]
            };

            // Handle OPTIONS preflight requests (CORS)
            if method == "OPTIONS" {
                debug!("[HTTP] Handling OPTIONS preflight request");
                if let Some(cors_header) = cors_allow_origin {
                    let http_response = format!(
                            "HTTP/1.1 204 No Content\r\n{}\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-API-Key\r\nAccess-Control-Max-Age: 86400\r\nConnection: close\r\n\r\n",
                            cors_header
                        );
                    send_reply(&mut stream, http_response.as_bytes()).await;
                } else {
                    // No CORS configured - return 204 without CORS headers
                    let http_response = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                    send_reply(&mut stream, http_response.as_bytes()).await;
                }
                return;
            }

            // Check for /health endpoint
            if header_str.starts_with("GET /health") {
                // A stalled chain is unhealthy (503), so a monitor sees it.
                let stalled = chain_watch_clone
                    .as_ref()
                    .and_then(|watch| watch.stalled_for(now_ms()));
                let health_status = match stalled {
                    Some(idle) => serde_json::json!({
                        "status": "stalled",
                        "seconds_since_last_block": idle.as_secs(),
                        "timestamp": now_ms() / 1000
                    }),
                    None => serde_json::json!({
                        "status": "healthy",
                        "timestamp": now_ms() / 1000
                    }),
                };
                let status_line = if stalled.is_some() {
                    "503 Service Unavailable"
                } else {
                    "200 OK"
                };
                let response_json = serde_json::to_string(&health_status).unwrap();
                let cors_part = cors_allow_origin
                    .as_ref()
                    .map(|h| format!("\r\n{}", h))
                    .unwrap_or_default();
                let http_response = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status_line,
                        cors_part,
                        response_json.len(),
                        response_json
                    );
                send_reply(&mut stream, http_response.as_bytes()).await;
                return;
            }

            // Check for /ready endpoint
            if header_str.starts_with("GET /ready") {
                // Use the proper ready flag for readiness check
                // This flag is set when the node has completed initialization and sync
                let ready_guard = ready_clone.read().await;
                let is_ready = *ready_guard;
                drop(ready_guard);
                let status_code = if is_ready {
                    "200 OK"
                } else {
                    "503 Service Unavailable"
                };
                let ready_status = serde_json::json!({
                    "ready": is_ready,
                    "timestamp": now_ms() / 1000
                });
                let response_json = serde_json::to_string(&ready_status).unwrap();
                let cors_part = cors_allow_origin
                    .as_ref()
                    .map(|h| format!("\r\n{}", h))
                    .unwrap_or_default();
                let http_response = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status_code,
                        cors_part,
                        response_json.len(),
                        response_json
                    );
                send_reply(&mut stream, http_response.as_bytes()).await;
                return;
            }

            // Check for /metrics endpoint
            if header_str.starts_with("GET /metrics") {
                // The numbers show peers, the pool and bans, and collecting them takes
                // locks, so a node with an API key answers only a caller that sends
                // it: as X-API-Key, or as `Authorization: Bearer`, the way Prometheus
                // sends a credential.
                let bearer = header_str.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    let value = value.trim();
                    let scheme = value.get(..7)?;
                    (name.eq_ignore_ascii_case("authorization")
                        && scheme.eq_ignore_ascii_case("bearer "))
                    .then(|| value[7..].trim().to_string())
                });
                let key = api_key.as_deref().or(bearer.as_deref());
                let refusal: Option<&[u8]> = match rpc_server_clone.check_key(key, client_ip).await {
                    Some(true) => None,
                    Some(false) => Some(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ),
                    None => Some(TOO_MANY_REQUESTS),
                };
                if let Some(reply) = refusal {
                    send_reply(&mut stream, reply).await;
                    return;
                }
                // Collect everything before locking the metrics
                let peer_count = network_manager_clone
                    .as_ref()
                    .map(|nm| nm.peer_count())
                    .unwrap_or(0);
                let (banned_count, peer_latencies, orphan_pool) =
                    match network_manager_clone.as_ref() {
                        Some(nm) => (
                            nm.banned_count().await,
                            nm.get_peer_latencies_for_metrics().await,
                            nm.orphan_pool_size().await,
                        ),
                        None => (0, Vec::new(), (0, 0)),
                    };
                let mempool_sizes = mining_manager_clone
                    .as_ref()
                    .map(|mm| mm.get_mempool_sizes())
                    .unwrap_or((0, 0, 0, 0));
                // None while a block is being added: those metrics keep the values
                // of the last scrape.
                let chain = blockchain_clone
                    .as_ref()
                    .and_then(|bc| bc.try_read().ok())
                    .map(|bc| {
                        let stats = bc.get_dag_stats();
                        (
                            bc.latest_block_number(),
                            bc.transaction_count(),
                            bc.get_total_fees_burned(),
                            bc.get_tps(60),
                            (stats.blue_blocks as u64, stats.red_blocks as u64),
                        )
                    });
                let rpc_requests_total = rpc_server_clone.get_rpc_requests_total();
                let rpc_errors_total = rpc_server_clone.get_rpc_errors_total();

                let metrics_result = if let Some(ref metrics_handle) = metrics_clone {
                    let metrics_guard = metrics_handle.lock().unwrap_or_else(|e| e.into_inner());

                    // Update network metrics
                    metrics_guard.update_peers_connected(peer_count);
                    metrics_guard.update_peers_banned(banned_count);
                    metrics_guard.update_peer_latencies(&peer_latencies);
                    metrics_guard.update_peer_traffic(&crate::metrics::PEER_TRAFFIC);

                    // Update mempool metrics
                    metrics_guard.update_mempool_sizes(
                        mempool_sizes.0,
                        mempool_sizes.1,
                        mempool_sizes.2,
                        mempool_sizes.3,
                    );
                    metrics_guard.update_transaction_pool_size(mempool_sizes.0);

                    metrics_guard.update_stream_b_pool(crate::pow::stream_b_pool().stats());
                    metrics_guard.update_peer_blocks(
                        &crate::metrics::PEER_BLOCK_COUNTERS.snapshot(),
                        orphan_pool,
                    );

                    // Update blockchain metrics. Transaction, fee and RPC totals are
                    // kept by the chain and the RPC server; bring the counters up to
                    // them.
                    if let Some((height, tx_count, fees_burned, tps, dag_colours)) = chain {
                        metrics_guard.update_block_height(height);
                        metrics_guard.update_transactions_per_second(tps);
                        metrics_guard.update_dag_colours(dag_colours);
                        crate::metrics::raise_counter_to(
                            &metrics_guard.transactions_processed,
                            tx_count as f64,
                        );
                        crate::metrics::raise_counter_to(
                            &metrics_guard.total_fees_burned,
                            fees_burned as f64,
                        );
                    }
                    crate::metrics::raise_counter_to(
                        &metrics_guard.rpc_requests_total.with_label_values(&["all"]),
                        rpc_requests_total as f64,
                    );
                    crate::metrics::raise_counter_to(
                        &metrics_guard
                            .rpc_errors_total
                            .with_label_values(&["all", "all"]),
                        rpc_errors_total as f64,
                    );

                    metrics_guard.gather()
                } else {
                    Err(prometheus::Error::Msg("Metrics not enabled".to_string()))
                };

                let cors_part = cors_allow_origin
                    .as_ref()
                    .map(|h| format!("\r\n{}", h))
                    .unwrap_or_default();

                match metrics_result {
                    Ok(metrics_text) => {
                        let http_response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                cors_part,
                                metrics_text.len(),
                                metrics_text
                            );
                        send_reply(&mut stream, http_response.as_bytes()).await;
                    }
                    Err(_) => {
                        let error_msg = "Metrics unavailable";
                        let http_response = format!(
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                error_msg.len(),
                                error_msg
                            );
                        send_reply(&mut stream, http_response.as_bytes()).await;
                    }
                }
                return;
            }

            // Everything else is JSON-RPC, which is a POST.
            if method != "POST" {
                send_reply(
                    &mut stream,
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return;
            }

            // Check if node is ready before processing RPC requests
            let is_node_ready = *ready_clone.read().await;
            if !is_node_ready {
                // Node is still initializing - return 503 Service Unavailable
                let error_response = r#"{"jsonrpc":"2.0","error":{"code":-32000,"message":"Node is initializing, please try again in a few seconds"},"id":null}"#;
                let http_response = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        error_response.len(),
                        error_response
                    );
                send_reply(&mut stream, http_response.as_bytes()).await;
                return;
            }

            let reply = rpc_server_clone
                .handle_body(body, api_key.as_deref(), client_ip)
                .await;
            let cors_header = cors_allow_origin
                .map(|h| format!("{}\r\n", h))
                .unwrap_or_default();
            let mut http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                cors_header,
                reply.len()
            )
            .into_bytes();
            http_response.extend_from_slice(&reply);
            send_reply(&mut stream, &http_response).await;
        });
    }
}

/// Load peers from data_dir/peers.json (peer persistence), each with the node ID it
/// proved when it was saved, if any (`id@IP:PORT`, D5-4).
async fn load_peers(
    data_dir: &str,
) -> Result<Vec<(SocketAddr, Option<crate::quic_transport::NodeId>)>, String> {
    let path = PathBuf::from(data_dir).join("peers.json");
    let json = match tokio::fs::read_to_string(&path).await {
        Ok(json) => json,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("cannot read {:?}: {}", path, e)),
    };
    let list: Vec<String> =
        serde_json::from_str(&json).map_err(|e| format!("cannot read {:?}: {}", path, e))?;
    let mut peers = Vec::with_capacity(list.len());
    for entry in &list {
        match crate::network::parse_peer(entry) {
            Ok(peer) => peers.push(peer),
            Err(e) => warn!("Skipping a saved peer in {:?}: {}", path, e),
        }
    }
    if !peers.is_empty() {
        info!("Loaded {} peer(s) from {:?}", peers.len(), path);
    }
    Ok(peers)
}

/// Save peer list to data_dir/peers.json (peer persistence).
async fn save_peers(network: &Arc<NetworkManager>, data_dir: &str) -> Result<(), String> {
    let peers = network.peers_to_save().await;
    if peers.is_empty() {
        return Ok(());
    }
    let mut list = Vec::with_capacity(peers.len());
    for addr in peers {
        list.push(crate::network::format_peer(
            addr,
            network.peer_node_id(addr).await,
        ));
    }
    write_peers(&list, data_dir).await
}

/// Replace peers.json in one step: a crash part way leaves the old list, not half of
/// the new one.
async fn write_peers(list: &[String], data_dir: &str) -> Result<(), String> {
    let json = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    let path = PathBuf::from(data_dir).join("peers.json");
    let tmp_path = PathBuf::from(data_dir).join("peers.json.tmp");
    let replace = async {
        tokio::fs::create_dir_all(data_dir).await?;
        let mut file = tokio::fs::File::create(&tmp_path).await?;
        tokio::io::AsyncWriteExt::write_all(&mut file, json.as_bytes()).await?;
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&tmp_path, &path).await
    };
    replace.await.map_err(|e: std::io::Error| e.to_string())
}

/// Create a deterministic genesis block that all nodes will share
/// This ensures all nodes start from the same chain state
/// Refuse to run on another network's genesis (SEC-17). `pin` is the operator's
/// `--genesis-hash`; without one any genesis is accepted.
fn check_genesis_pin(
    pin: Option<crate::types::Hash>,
    genesis: crate::types::Hash,
) -> Result<(), String> {
    match pin {
        Some(pin) if pin != genesis => Err(format!(
            "Genesis hash 0x{} does not match --genesis-hash 0x{}: this data dir or genesis \
             config belongs to another network",
            hex::encode(genesis),
            hex::encode(pin)
        )),
        _ => Ok(()),
    }
}

fn create_deterministic_genesis(
    config: &GenesisConfig,
    chain_id: u64,
    allocations_digest: crate::types::Hash,
) -> crate::blockchain::Block {
    use crate::blockchain::{Block, BlockHeader};
    use crate::types::StreamType;

    // Fixed genesis timestamp for deterministic genesis block across all nodes
    // Jan 1, 2025 00:00:00 UTC
    const IRONDAG_GENESIS_TIMESTAMP: u64 = 1735689600;

    // Create genesis header with fixed parameters
    // EIP-1559: Genesis block uses initial base fee
    let mut header = BlockHeader::new(
        vec![], // No parent hashes
        0,      // Block number 0
        StreamType::StreamA,
        4,                               // K parameter
        crate::mining::BASE_FEE_INITIAL, // Initial base fee for EIP-1559
    );

    // Use fixed genesis timestamp when config.timestamp is 0 for deterministic genesis
    // This ensures all nodes create identical genesis blocks
    header.timestamp = if config.timestamp == 0 {
        IRONDAG_GENESIS_TIMESTAMP
    } else {
        config.timestamp
    };

    // Balances are set separately, so commit to them here, with the network era and
    // chain ID: nodes with different allocations (D0b), or of another era or chain
    // (D-1), get different genesis hashes and reject each other's chains.
    header.state_root =
        GenesisConfig::genesis_commitment(crate::types::NETWORK_ERA, chain_id, allocations_digest);

    // Create genesis block with no transactions
    Block::new(header, vec![])
}

#[cfg(test)]
mod rpc_exposure_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The default allows 100 raw transaction submissions a minute per IP with a
    /// burst of 20. A higher `--rpc-tx-submit-limit` gets one second's worth of burst.
    #[test]
    fn tx_submission_limit_defaults_and_burst() {
        assert_eq!(NodeConfig::default().rpc_tx_submit_limit, 100);
        assert_eq!(tx_submit_burst(100), 20);
        assert_eq!(tx_submit_burst(12_000), 200);
    }

    #[test]
    fn rpc_binds_to_loopback_by_default() {
        assert!(NodeConfig::default().rpc_bind.is_loopback());
    }

    #[test]
    fn unauthenticated_rpc_only_allowed_on_loopback() {
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let lan: IpAddr = "192.168.1.10".parse().unwrap();
        assert!(check_rpc_exposure(IpAddr::V4(Ipv4Addr::LOCALHOST), true).is_ok());
        assert!(check_rpc_exposure("::1".parse().unwrap(), true).is_ok());
        assert!(check_rpc_exposure(any, true).is_err());
        assert!(check_rpc_exposure(lan, true).is_err());
        // With authentication on, exposing RPC is the operator's choice.
        assert!(check_rpc_exposure(any, false).is_ok());
    }

    async fn exchange(port: u16, request: &[u8]) -> String {
        let mut stream = None;
        for _ in 0..50 {
            if let Ok(s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                stream = Some(s);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let mut stream = stream.expect("RPC server did not start");
        stream.write_all(request).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut reply),
        )
        .await
        .expect("RPC server did not answer within 5s")
        .unwrap();
        String::from_utf8_lossy(&reply).into_owned()
    }

    /// TLS files that cannot be read stop the node. The RPC server used to give up
    /// alone and leave the node running without it.
    #[tokio::test]
    async fn unreadable_tls_files_are_an_error() {
        let missing = std::env::temp_dir().join("irondag-no-such-cert.pem");
        let missing = missing.to_string_lossy();
        let err = bind_rpc(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            Some(&missing),
            Some(&missing),
        )
        .await
        .err()
        .expect("missing TLS files are refused");
        assert!(err.contains("TLS certificate"), "{}", err);
    }

    /// A node's RPC server with these allowed origins and TLS files, and its port.
    async fn serve(origins: &[&str], tls: Option<(String, String)>) -> u16 {
        let blockchain = Arc::new(RwLock::new(Blockchain::new()));
        serve_with(RpcServer::without_auth(blockchain), origins, tls).await
    }

    /// `serve` with a given RPC server.
    async fn serve_with(
        rpc_server: impl Into<Arc<RpcServer>>,
        origins: &[&str],
        tls: Option<(String, String)>,
    ) -> u16 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (cert, key) = tls.unzip();
        let (listener, tls) = bind_rpc(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            cert.as_deref(),
            key.as_deref(),
        )
        .await
        .unwrap();
        tokio::spawn(start_rpc_server(
            listener,
            tls,
            rpc_server.into(),
            None,
            Arc::new(RwLock::new(true)),
            origins.iter().map(|o| o.to_string()).collect(),
            None,
            None,
            None,
            None,
        ));
        port
    }

    /// The headers end at the first blank line. One inside the body used to move
    /// the end there, so the body was cut and its text read as headers.
    #[tokio::test]
    async fn a_blank_line_in_the_body_is_not_the_end_of_the_headers() {
        let port = serve(&["https://ok.example"], None).await;
        let body = "{\"jsonrpc\":\"2.0\",\r\nOrigin: https://ok.example\r\n\r\n\"id\":7}";
        let valid = "{\"jsonrpc\":\"2.0\",\r\n\r\n\n\n\"method\":\"eth_chainId\",\"id\":7}";
        let post = |body: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
        };
        let reply = exchange(port, post(valid).as_bytes()).await;
        assert!(
            reply.contains(r#""id":7"#) && reply.contains("result"),
            "{reply}"
        );
        let reply = exchange(port, post(body).as_bytes()).await;
        assert!(reply.contains("Parse error"), "{reply}");
        assert!(!reply.contains("Access-Control-Allow-Origin"), "{reply}");
    }

    /// An error reply is valid JSON even when the reason quotes the request, and an
    /// origin with a line break in it is not echoed.
    #[tokio::test]
    async fn error_replies_do_not_carry_raw_request_text() {
        let port = serve(&["*"], None).await;
        let body = r#"{"jsonrpc":"2.0","method":5,"id":"x"}"#;
        for (origin, echoed) in [
            ("https://a.example", true),
            ("https://a\rX-Added: 1", false),
        ] {
            let request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nOrigin: {}\r\nContent-Length: {}\r\n\r\n{}",
                origin,
                body.len(),
                body
            );
            let reply = exchange(port, request.as_bytes()).await;
            assert_eq!(
                reply.contains("Access-Control-Allow-Origin"),
                echoed,
                "{reply}"
            );
            let json = reply.split_once("\r\n\r\n").unwrap().1;
            let json: serde_json::Value = serde_json::from_str(json).expect(json);
            assert_eq!(json["error"]["code"], -32600);
        }
        let reply = exchange(
            port,
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n\"x\"",
        )
        .await;
        let json = reply.split_once("\r\n\r\n").unwrap().1;
        serde_json::from_str::<serde_json::Value>(json).expect(json);
    }

    /// A client that connects to an HTTPS port and says nothing is dropped.
    #[tokio::test]
    async fn a_silent_tls_client_is_dropped() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&cert, made.cert.pem()).unwrap();
        std::fs::write(&key, made.key_pair.serialize_pem()).unwrap();
        let path = |p: std::path::PathBuf| p.to_string_lossy().into_owned();
        let port = serve(&[], Some((path(cert), path(key)))).await;
        let mut client = None;
        for _ in 0..50 {
            client = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .ok();
            if client.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let mut client = client.expect("RPC server did not start");
        // The paused clock jumps ahead whenever no task has work, even if the system hasn't
        // delivered the connection to the server yet. So it goes a second at a time, with
        // a real pause after each for the sockets to catch up.
        tokio::time::pause();
        let mut byte = [0u8; 1];
        let mut read = None;
        for _ in 0..600 {
            let second = std::time::Duration::from_secs(1);
            read = tokio::time::timeout(second, client.read(&mut byte))
                .await
                .ok();
            if read.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let read = read.expect("still connected after ten minutes");
        assert!(!matches!(read, Ok(1..)));
    }

    /// A client that does not read its reply cannot hold the connection's task.
    #[tokio::test]
    async fn a_reply_nobody_reads_is_given_up() {
        tokio::time::pause();
        let (mut server, _client) = tokio::io::duplex(16);
        tokio::time::timeout(
            std::time::Duration::from_secs(600),
            send_reply(&mut server, &[0u8; 1024]),
        )
        .await
        .expect("still sending after ten minutes");
    }

    #[tokio::test]
    async fn http_layer_answers_get_and_rejects_oversized_body() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let blockchain = Arc::new(RwLock::new(Blockchain::new()));
        let rpc_server = Arc::new(RpcServer::without_auth(blockchain));
        let (listener, tls) = bind_rpc(IpAddr::V4(Ipv4Addr::LOCALHOST), port, None, None)
            .await
            .unwrap();
        tokio::spawn(start_rpc_server(
            listener,
            tls,
            rpc_server,
            None,
            Arc::new(RwLock::new(true)),
            vec![],
            None,
            None,
            None,
            None,
        ));

        // A GET has no Content-Length; the server must answer, not wait for a body.
        let reply = exchange(port, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{}", reply);

        let reply = exchange(
            port,
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2000000\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 413"), "{}", reply);

        // The server reads a body by Content-Length only. A chunked one is refused,
        // whatever the header's case or spacing, with or without a Content-Length.
        for request in [
            &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\ntransfer-encoding : chunked\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            let reply = exchange(port, request).await;
            assert!(reply.starts_with("HTTP/1.1 501"), "{}", reply);
        }

        let body = br#"{"jsonrpc":"2.0","method":"eth_chainId","id":7}"#;
        let mut request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        let reply = exchange(port, &request).await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{}", reply);
        assert!(
            reply.contains(r#""id":7"#) && reply.contains("result"),
            "{}",
            reply
        );
    }
    /// One address may hold `RPC_MAX_CONNECTIONS_PER_IP` RPC connections; others still get
    /// in, a closed connection frees its place, and loopback is not counted.
    #[test]
    fn rpc_connections_per_address_are_limited() {
        let slots = Arc::new(RpcIpSlots::default());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut held: Vec<_> = (0..RPC_MAX_CONNECTIONS_PER_IP)
            .map(|_| slots.take(ip("203.0.113.5")).unwrap().unwrap())
            .collect();
        assert!(slots.take(ip("203.0.113.5")).is_err());
        // The same address mapped into IPv6 is the same address.
        assert!(slots.take(ip("::ffff:203.0.113.5")).is_err());
        assert!(slots.take(ip("198.51.100.7")).unwrap().is_some());
        held.pop();
        assert!(slots.take(ip("203.0.113.5")).unwrap().is_some());

        // An IPv6 /64 counts as one address.
        let _v6: Vec<_> = (0..RPC_MAX_CONNECTIONS_PER_IP)
            .map(|i| {
                slots
                    .take(ip(&format!("2001:db8:1:2::{:x}", i + 1)))
                    .unwrap()
                    .unwrap()
            })
            .collect();
        assert!(slots.take(ip("2001:db8:1:2:ffff::1")).is_err());
        assert!(slots.take(ip("2001:db8:1:3::1")).unwrap().is_some());

        for _ in 0..RPC_MAX_CONNECTIONS_PER_IP * 2 {
            assert!(slots.take(ip("127.0.0.1")).unwrap().is_none());
            assert!(slots.take(ip("::1")).unwrap().is_none());
        }
    }

    /// Every visitor of a reverse proxy comes from the proxy's address, so that address
    /// is not held to one visitor's limit. Its neighbours still are.
    #[test]
    fn the_trusted_proxy_is_not_held_to_one_visitors_connections() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let slots = Arc::new(RpcIpSlots {
            trusted_proxy: Some(ip("192.0.2.1")),
            ..Default::default()
        });
        for _ in 0..RPC_MAX_CONNECTIONS_PER_IP * 2 {
            assert!(slots.take(ip("192.0.2.1")).unwrap().is_none());
            assert!(slots.take(ip("::ffff:192.0.2.1")).unwrap().is_none());
        }
        let _held: Vec<_> = (0..RPC_MAX_CONNECTIONS_PER_IP)
            .map(|_| slots.take(ip("192.0.2.2")).unwrap().unwrap())
            .collect();
        assert!(slots.take(ip("192.0.2.2")).is_err());
    }

    #[test]
    fn host_and_content_type_checks() {
        for host in [
            "localhost",
            "LOCALHOST:8546",
            "127.0.0.1",
            "127.0.0.1:28546",
            "[::1]",
            "[::1]:8546",
            "::1",
        ] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "evil.example",
            "evil.example:8546",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "[::1",
            "[2001:db8::1]:80",
            "10.0.0.1",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
        assert!(is_json_content_type(" Application/JSON; charset=utf-8"));
        assert!(!is_json_content_type("text/plain"));
        assert!(!is_json_content_type("application/x-www-form-urlencoded"));
    }

    /// JSON-RPC needs a POST with a JSON body; a loopback node answers only a Host that
    /// names this machine; OPTIONS and GET do not wait for a body.
    #[tokio::test]
    async fn rpc_needs_a_json_post_and_a_local_host() {
        let port = serve(&[], None).await;
        let body = r#"{"jsonrpc":"2.0","method":"eth_chainId","id":7}"#;
        let post = |host: &str, content_type: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        for (request, status) in [
            (post("localhost", "text/plain"), "415"),
            (
                post("localhost", "application/x-www-form-urlencoded"),
                "415",
            ),
            (post("evil.example", "application/json"), "403"),
            (post("evil.example:8546", "application/json"), "403"),
            (
                post(
                    &format!("127.0.0.1:{port}"),
                    "application/json; charset=utf-8",
                ),
                "200",
            ),
            (post("[::1]", "application/json"), "200"),
            (
                "PUT / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
                "405",
            ),
            (
                "GET /nothing HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
                "404",
            ),
            // A Content-Length on these is not waited for.
            (
                "GET /health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n"
                    .to_string(),
                "200",
            ),
            (
                "OPTIONS / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n".to_string(),
                "204",
            ),
        ] {
            let reply = exchange(port, request.as_bytes()).await;
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {status}")),
                "{request:?} -> {reply}"
            );
        }
    }

    /// A refusal sent before the body is read still reaches a client that sends the
    /// whole body first. Closing at once reset the connection, and the reply was lost.
    #[tokio::test]
    async fn a_refusal_reaches_a_client_that_is_still_sending() {
        let port = serve(&[], None).await;
        let body = "x".repeat(4 * RPC_MAX_BODY_BYTES);
        for (content_type, status) in [("text/plain", "415"), ("application/json", "413")] {
            let request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let reply = exchange(port, request.as_bytes()).await;
            assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
        }
    }

    /// A request without the API key gets the smaller body limit; with the key, the
    /// full one.
    #[tokio::test]
    async fn a_request_without_the_api_key_gets_the_smaller_body_limit() {
        let mut rpc_server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
        rpc_server.set_api_key("test-key-for-body-limits".to_string());
        let port = serve_with(rpc_server, &[], None).await;
        let pad = "x".repeat(RPC_PUBLIC_MAX_BODY_BYTES);
        let body = format!(r#"{{"jsonrpc":"2.0","method":"eth_chainId","id":7,"pad":"{pad}"}}"#);
        // The limit is decided from Content-Length, so the refused requests send only
        // their headers.
        let headers = |key: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{key}Content-Length: {}\r\n\r\n",
                body.len()
            )
        };
        let reply = exchange(port, headers("").as_bytes()).await;
        assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
        let reply = exchange(port, headers("X-API-Key: wrong\r\n").as_bytes()).await;
        assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
        let request = headers("X-API-Key: test-key-for-body-limits\r\n") + &body;
        let reply = exchange(port, request.as_bytes()).await;
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.contains(r#""id":7"#),
            "{reply}"
        );
    }

    /// A wrong key uses up the sender's rate limit wherever a key changes the reply:
    /// on `/metrics` and in the body limit. Once it is used up, the right key gets
    /// the same refusal as a wrong one.
    #[tokio::test]
    async fn wrong_keys_use_up_the_rate_limit() {
        let mut rpc_server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
        rpc_server.set_api_key("right".to_string());
        rpc_server.set_per_ip_rate_limiter(Arc::new(
            crate::rpc::rate_limit::PerIpRateLimiter::new(3, 0.0),
        ));
        let port = serve_with(rpc_server, &[], None).await;
        let metrics = |key: &str| format!("GET /metrics HTTP/1.1\r\nHost: localhost\r\n{key}\r\n");
        // Only the headers, as in the test above.
        let large = |key: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{key}Content-Length: {}\r\n\r\n",
                RPC_PUBLIC_MAX_BODY_BYTES + 1
            )
        };
        // This server collects no metrics, so the right key gets 503.
        for (i, (request, status)) in [
            (metrics("X-API-Key: right\r\n"), "503"),
            (metrics("X-API-Key: right\r\n"), "503"),
            (metrics("X-API-Key: right\r\n"), "503"),
            (metrics("X-API-Key: right\r\n"), "503"),
            (metrics(""), "401"),
            (metrics("X-API-Key: wrong\r\n"), "401"),
            (metrics("Authorization: Bearer wrong\r\n"), "401"),
            (large("X-API-Key: wrong\r\n"), "413"),
            (metrics("X-API-Key: wrong\r\n"), "429"),
            (metrics("X-API-Key: right\r\n"), "429"),
            (metrics("Authorization: Bearer right\r\n"), "429"),
            (large("X-API-Key: wrong\r\n"), "429"),
            (large("X-API-Key: right\r\n"), "429"),
            (metrics(""), "401"),
            (large(""), "413"),
        ]
        .into_iter()
        .enumerate()
        {
            let reply = exchange(port, request.as_bytes()).await;
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {status}")),
                "request {i}, expected {status}: {reply}"
            );
        }
        // An ordinary call still gets the JSON-RPC error.
        let body = r#"{"jsonrpc":"2.0","method":"eth_chainId","id":7}"#;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-API-Key: right\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let reply = exchange(port, request.as_bytes()).await;
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.contains("-32005"),
            "{reply}"
        );
    }

    /// A call that isn't a valid request gets its own error, with its `id` and the
    /// reason, and the other calls of its batch are answered.
    #[tokio::test]
    async fn a_malformed_call_gets_its_own_error() {
        let port = serve(&[], None).await;
        let ask = |body: &str| {
            let request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            async move {
                let reply = exchange(port, request.as_bytes()).await;
                let json = reply.split_once("\r\n\r\n").unwrap().1;
                serde_json::from_str::<serde_json::Value>(json).expect(json)
            }
        };
        let id = |reply: &serde_json::Value| reply["id"].clone();
        for (body, reason, call_id) in [
            (
                r#"{"jsonrpc":"2.0","id":1}"#,
                "missing field `method`",
                serde_json::json!(1),
            ),
            (
                r#"{"jsonrpc":"2.0","method":5,"id":"x"}"#,
                "expected a string",
                serde_json::json!("x"),
            ),
            ("7", "not a JSON object", serde_json::json!(null)),
            ("[]", "empty batch", serde_json::json!(null)),
        ] {
            let reply = ask(body).await;
            assert_eq!(reply["error"]["code"], -32600, "{body}: {reply}");
            let message = reply["error"]["message"].as_str().unwrap();
            assert!(message.contains(reason), "{body}: {reply}");
            assert_eq!(id(&reply), call_id, "{body}: {reply}");
        }

        let call = |id: u8| format!(r#"{{"jsonrpc":"2.0","method":"eth_chainId","id":{id}}}"#);
        let batch = format!(
            r#"[{},{{"id":2}},3,["2.0","eth_chainId",null,4],{}]"#,
            call(1),
            call(5)
        );
        let reply = ask(&batch).await;
        let replies = reply.as_array().expect("a batch gets an array");
        let codes: Vec<_> = replies
            .iter()
            .map(|r| r["error"]["code"].as_i64())
            .collect();
        let refused = Some(-32600);
        assert_eq!(codes, [None, refused, refused, refused, None], "{reply}");
        let ids: Vec<_> = replies.iter().map(id).collect();
        assert_eq!(
            serde_json::json!(ids),
            serde_json::json!([1, 2, null, null, 5])
        );
    }

    /// A body that isn't a JSON-RPC request and a batch that is too long count like
    /// any other refused call: one request, one error, one from the rate limit.
    #[tokio::test]
    async fn refused_bodies_count_as_requests() {
        let mut rpc_server = RpcServer::without_auth(Arc::new(RwLock::new(Blockchain::new())));
        rpc_server.set_per_ip_rate_limiter(Arc::new(
            crate::rpc::rate_limit::PerIpRateLimiter::new(5, 0.0),
        ));
        let counts = Arc::new(rpc_server);
        let port = serve_with(counts.clone(), &[], None).await;
        let call = r#"{"jsonrpc":"2.0","method":"eth_chainId","id":7}"#;
        let long_batch = format!("[{}]", vec![call; 101].join(",")).into_bytes();
        let call = call.as_bytes();
        for (i, (body, expected, errors)) in [
            (&b""[..], "Empty request body", 1),
            (b"{not json", "-32700", 2),
            (b"\"\xff\"", "-32700", 3),
            (&long_batch, "Batch too large", 4),
            (call, "result", 4),
            (b"", "-32005", 5),
            (b"{not json", "-32005", 6),
            (&long_batch, "-32005", 7),
            (call, "-32005", 8),
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            request.extend_from_slice(body);
            let reply = exchange(port, &request).await;
            assert!(
                reply.starts_with("HTTP/1.1 200") && reply.contains(expected),
                "request {i}, expected {expected}: {reply}"
            );
            assert_eq!(counts.get_rpc_requests_total(), i as u64 + 1, "request {i}");
            assert_eq!(counts.get_rpc_errors_total(), errors, "request {i}");
        }
    }

    /// A chain with no new block for `STALL_AFTER` is reported stalled, and a new
    /// block starts the clock again.
    #[test]
    fn chain_watch_reports_a_chain_without_new_blocks() {
        let number = Arc::new(std::sync::atomic::AtomicU64::new(5));
        let watch = ChainWatch::new(number.clone(), 0);
        let minute = 60_000;
        assert_eq!(watch.stalled_for(9 * minute), None);
        assert_eq!(watch.stalled_for(10 * minute), Some(STALL_AFTER));
        number.store(6, std::sync::atomic::Ordering::Release);
        assert_eq!(watch.stalled_for(11 * minute), None);
        assert_eq!(watch.stalled_for(20 * minute), None);
        assert_eq!(watch.stalled_for(21 * minute), Some(STALL_AFTER));
    }

    /// `/health` answers 503 with the idle time while the chain is stalled, so an
    /// outside monitor can tell.
    #[tokio::test]
    async fn health_is_unavailable_while_the_chain_is_stalled() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let blockchain = Arc::new(RwLock::new(Blockchain::new()));
        let rpc_server = Arc::new(RpcServer::without_auth(blockchain));
        let number = Arc::new(std::sync::atomic::AtomicU64::new(3));
        let last_block_ms = now_ms() - STALL_AFTER.as_millis() as u64 - 60_000;
        let watch = Arc::new(ChainWatch::new(number, last_block_ms));
        let (listener, tls) = bind_rpc(IpAddr::V4(Ipv4Addr::LOCALHOST), port, None, None)
            .await
            .unwrap();
        tokio::spawn(start_rpc_server(
            listener,
            tls,
            rpc_server,
            None,
            Arc::new(RwLock::new(true)),
            vec![],
            None,
            None,
            None,
            Some(watch),
        ));
        let reply = exchange(
            port,
            b"GET /health HTTP/1.1
Host: localhost

",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 503"), "{}", reply);
        assert!(reply.contains(r#""status":"stalled""#), "{}", reply);
    }

    /// `/metrics` answers with the Prometheus text when the node has a chain. It
    /// used to read the burned-fee total with `blocking_read` inside the runtime,
    /// which panicked and closed the connection with no reply.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metrics_answers_with_a_chain_attached() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let blockchain = Arc::new(RwLock::new(Blockchain::new()));
        blockchain.read().await.add_burned_fees(7).await;
        let rpc_server = Arc::new(RpcServer::without_auth(blockchain.clone()));
        let (listener, tls) = bind_rpc(IpAddr::V4(Ipv4Addr::LOCALHOST), port, None, None)
            .await
            .unwrap();
        tokio::spawn(start_rpc_server(
            listener,
            tls,
            rpc_server,
            Some(crate::metrics::create_metrics().unwrap()),
            Arc::new(RwLock::new(true)),
            vec![],
            None,
            None,
            Some(blockchain),
            None,
        ));
        let reply = exchange(port, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{}", reply);
        assert!(reply.contains("irondag_total_fees_burned 7"), "{}", reply);
    }

    /// A node with an API key answers `/metrics` only with the key, sent as
    /// X-API-Key or as a Prometheus bearer credential.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metrics_needs_the_key_when_the_node_has_one() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let blockchain = Arc::new(RwLock::new(Blockchain::new()));
        let mut rpc_server = RpcServer::without_auth(blockchain.clone());
        rpc_server.set_api_key("metrics-test-key".to_string());
        let (listener, tls) = bind_rpc(IpAddr::V4(Ipv4Addr::LOCALHOST), port, None, None)
            .await
            .unwrap();
        tokio::spawn(start_rpc_server(
            listener,
            tls,
            Arc::new(rpc_server),
            Some(crate::metrics::create_metrics().unwrap()),
            Arc::new(RwLock::new(true)),
            vec![],
            None,
            None,
            Some(blockchain),
            None,
        ));
        for (headers, status) in [
            ("", "401"),
            ("X-API-Key: wrong\r\n", "401"),
            ("Authorization: Bearer wrong\r\n", "401"),
            ("Authorization: Basic metrics-test-key\r\n", "401"),
            ("x-api-key: metrics-test-key\r\n", "200"),
            ("authorization: bearer metrics-test-key\r\n", "200"),
        ] {
            let request = format!("GET /metrics HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n");
            let reply = exchange(port, request.as_bytes()).await;
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {status}")),
                "{headers:?}: {reply}"
            );
        }
    }
}

#[cfg(test)]
mod sync_round_tests {
    use super::start_sync_round;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// One round at a time, its peers one after another: a second round cannot
    /// start while the first runs, so two peers' sessions never download at once.
    #[tokio::test]
    async fn sync_rounds_run_one_at_a_time() {
        let running = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let release = Arc::new(Notify::new());
        let sync = {
            let (log, release) = (log.clone(), release.clone());
            move |addr: SocketAddr| {
                let (log, release) = (log.clone(), release.clone());
                async move {
                    log.lock().unwrap().push(("start", addr.port()));
                    release.notified().await;
                    log.lock().unwrap().push(("end", addr.port()));
                }
            }
        };
        assert!(!start_sync_round(&running, vec![], sync.clone()));
        assert!(start_sync_round(
            &running,
            vec![peer(1), peer(2)],
            sync.clone()
        ));
        tokio::task::yield_now().await;
        assert!(!start_sync_round(&running, vec![peer(3)], sync.clone()));
        assert_eq!(*log.lock().unwrap(), [("start", 1)]);

        release.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        release.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            *log.lock().unwrap(),
            [("start", 1), ("end", 1), ("start", 2), ("end", 2)]
        );
        assert!(!running.load(Ordering::Acquire));
        assert!(start_sync_round(&running, vec![peer(3)], sync));
    }

    /// A session that panics still ends the round, so syncing does not stop for good.
    #[tokio::test]
    async fn a_panicking_session_ends_the_round() {
        let running = Arc::new(AtomicBool::new(false));
        assert!(start_sync_round(&running, vec![peer(1)], |_| async {
            panic!("session failed")
        }));
        for _ in 0..50 {
            if !running.load(Ordering::Acquire) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the round never ended");
    }
}

#[cfg(test)]
mod rpc_url_tests {
    use super::*;

    #[test]
    fn rpc_url_follows_the_address_and_tls_settings() {
        let url = |bind: &str, tls: bool| {
            let file = tls.then(|| "file.pem".to_string());
            NodeConfig {
                rpc_bind: bind.parse().unwrap(),
                rpc_port: 8546,
                tls_cert_path: file.clone(),
                tls_key_path: file,
                ..Default::default()
            }
            .rpc_url()
        };
        assert_eq!(url("127.0.0.1", false), "http://127.0.0.1:8546");
        assert_eq!(url("192.0.2.1", true), "https://192.0.2.1:8546");
        assert_eq!(url("::1", false), "http://[::1]:8546");
        assert_eq!(url("0.0.0.0", false), "http://127.0.0.1:8546");
        assert_eq!(url("::", true), "https://[::1]:8546");
    }
}

#[cfg(test)]
mod accept_tests {
    use super::*;

    /// An error of the node's own, such as no file handles left, is waited out. A
    /// client that hung up before it was accepted holds up nobody.
    #[tokio::test(start_paused = true)]
    async fn only_an_error_of_the_nodes_own_is_waited_out() {
        use std::io::{Error, ErrorKind};
        async fn waited(error: Error) -> std::time::Duration {
            let start = tokio::time::Instant::now();
            let mut results = vec![Ok("next"), Err(error)];
            let connection = accept_next(|| std::future::ready(results.pop().unwrap())).await;
            assert_eq!(connection, "next");
            start.elapsed()
        }
        let second = std::time::Duration::from_secs(1);
        assert!(waited(Error::from_raw_os_error(24)).await >= second);
        assert!(waited(ErrorKind::ConnectionAborted.into()).await < second);
    }
}

#[cfg(test)]
mod saved_peers_tests {
    use super::*;

    #[tokio::test]
    async fn saved_peers_are_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data").to_string_lossy().into_owned();
        assert_eq!(load_peers(&data_dir).await, Ok(vec![]), "no file yet");

        let id = "ab".repeat(32);
        let first = [format!("{id}@192.0.2.1:8080"), "192.0.2.2:8080".into()];
        write_peers(&first, &data_dir).await.unwrap();
        // A crash between the write and the rename leaves the old list in force.
        let tmp_path = PathBuf::from(&data_dir).join("peers.json.tmp");
        std::fs::write(&tmp_path, "[\"192.0").unwrap();
        let peers = load_peers(&data_dir).await.unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(
            crate::network::format_peer(peers[0].0, peers[0].1),
            first[0]
        );
        assert_eq!(
            crate::network::format_peer(peers[1].0, peers[1].1),
            first[1]
        );

        // The next save replaces both files. A bad entry costs only itself.
        let second = ["not a peer".to_string(), "192.0.2.3:8080".into()];
        write_peers(&second, &data_dir).await.unwrap();
        assert!(!tmp_path.exists());
        let peers = load_peers(&data_dir).await.unwrap();
        assert_eq!(peers, [("192.0.2.3:8080".parse().unwrap(), None)]);
    }
}

#[cfg(test)]
mod genesis_tests {
    use super::*;

    fn genesis_with(allocations: &[crate::types::GenesisAllocation]) -> crate::blockchain::Block {
        create_deterministic_genesis(
            &GenesisConfig::default(),
            DEFAULT_CHAIN_ID,
            GenesisConfig::allocations_digest(allocations).unwrap(),
        )
    }

    #[test]
    fn genesis_hash_commits_to_allocations() {
        let owner = crate::pqc::PqAccount::from_ml_dsa_seed(&[1u8; 32]);
        let funded =
            crate::types::GenesisAllocation::signed(&owner, 1_000, DEFAULT_CHAIN_ID).unwrap();

        // Deterministic for the same allocations...
        assert_eq!(genesis_with(&[]).hash, genesis_with(&[]).hash);
        // ...and different when anyone's balance differs, so such nodes never peer.
        assert_ne!(
            genesis_with(&[]).hash,
            genesis_with(std::slice::from_ref(&funded)).hash
        );
        let mut richer = funded.clone();
        richer.balance += 1;
        assert_ne!(genesis_with(&[funded]).hash, genesis_with(&[richer]).hash);
    }

    /// D-1: the genesis block commits to the network era and the chain ID, so a
    /// restart into a new era, or another chain with the same allocations, has a
    /// different genesis hash and the `--genesis-hash` pin tells them apart.
    #[test]
    fn genesis_hash_commits_to_era_and_chain() {
        let digest = GenesisConfig::allocations_digest(&[]).unwrap();
        let commitment = |era, chain| GenesisConfig::genesis_commitment(era, chain, digest);
        let current = commitment(crate::types::NETWORK_ERA, DEFAULT_CHAIN_ID);
        assert_eq!(genesis_with(&[]).header.state_root, current);
        assert_ne!(
            current,
            commitment(crate::types::NETWORK_ERA - 1, DEFAULT_CHAIN_ID)
        );
        assert_ne!(current, commitment(crate::types::NETWORK_ERA, 11567));
        let other_chain = create_deterministic_genesis(&GenesisConfig::default(), 11567, digest);
        assert_ne!(genesis_with(&[]).hash, other_chain.hash);
    }

    /// GEN-1 (SPEC.md): this code builds the era-4 genesis the public testnet runs and
    /// pins, from the default config with no allocations. The hash is in
    /// `tests/vectors/consensus/era4.json` and `docs/testnet/POLICY.md`.
    #[test]
    fn era_4_genesis_is_the_published_pin() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/consensus/era4.json")).unwrap();
        let genesis = genesis_with(&[]);
        assert_eq!(
            hex::encode(genesis.hash),
            vectors["genesis"]["block_hash"].as_str().unwrap()
        );
        assert_eq!(genesis.header.timestamp, 1_735_689_600);
        assert_eq!(genesis.header.difficulty, 4);
        assert_eq!(genesis.header.cumulative_work, 4);
        assert!(genesis.header.pq_signature.is_none() && genesis.transactions.is_empty());
    }
}
