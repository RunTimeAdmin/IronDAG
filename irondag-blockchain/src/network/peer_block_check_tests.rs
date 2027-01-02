use super::*;
use crate::blockchain::BlockHeader;
use crate::types::StreamType;

fn bad_block(n: u64, stream: StreamType, kind: u64) -> Block {
    let difficulty = if kind == 1 {
        1 << 40
    } else {
        crate::pow::initial_difficulty(stream)
    };
    let header = BlockHeader::new(
        vec![[7u8; 32].into()],
        n + 1,
        stream,
        difficulty,
        1_000_000_000,
    );
    let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, n);
    if kind == 0 {
        tx.data = vec![0u8; crate::blockchain::MAX_BLOCK_SIZE];
    }
    let mut block = Block::new(header, vec![tx]);
    if kind == 2 {
        block.hash.0[0] ^= 0xff;
    }
    block
}

/// A peer on other rules sends invalid blocks in good faith: it is marked for
/// disconnection and never banned, however many it sends.
#[tokio::test]
async fn blocks_made_under_other_rules_do_not_ban_the_sender() {
    let forks = ForkSchedule::for_chain(1, Some(1), None, None).unwrap();
    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let from = SocketAddr::from(([10, 0, 0, 1], 9000));
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    for n in 1..=20 {
        let block = mined_block(&miner, StreamType::StreamA, n);
        block_seen.write().await.insert(block.hash, Instant::now());
        assert!(
            check_peer_block(&block, &forks, from, &block_seen, &peer_scores)
                .await
                .is_none()
        );
        assert!(!block_seen.read().await.contains_key(&block.hash));
    }
    let scores = peer_scores.read().await;
    assert!(scores[&from].wrong_rules);
    assert_eq!(scores[&from].invalid_blocks, 0);
    assert!(!is_peer_banned(&scores, &from));
}

/// H-1 roadmap check: 1,000 blocks that are oversized, carry no proof of work or
/// declare a hash they do not have are all refused before the chain or the
/// orphan pool sees them. Each one's hash is forgotten and the sender is banned.
#[tokio::test]
async fn invalid_blocks_are_refused_before_the_chain() {
    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let from = SocketAddr::from(([10, 0, 0, 1], 9000));

    for n in 0..1000u64 {
        let block = bad_block(n, StreamType::StreamA, n % 3);
        block_seen.write().await.insert(block.hash, Instant::now());
        let checked =
            check_peer_block(&block, &Default::default(), from, &block_seen, &peer_scores).await;
        assert!(checked.is_none(), "block {n} passed");
        assert!(!block_seen.read().await.contains_key(&block.hash));
    }
    let scores = peer_scores.read().await;
    assert!(scores[&from].banned_until.is_some());
}

/// N-7: a sync peer is penalised like a gossip peer. A bad proof of work bans
/// it at once; one oversized block does not.
#[test]
fn sync_block_penalties_match_gossip() {
    use crate::error::BlockValidationError as E;
    let mut scores = PeerScores::default();
    let bad_pow = SocketAddr::from(([10, 0, 0, 2], 9000));
    let oversized = SocketAddr::from(([10, 0, 0, 3], 9000));
    let hash = E::InvalidBlockHash {
        expected: String::new(),
        computed: String::new(),
    };
    penalize_peer(&mut scores, &bad_pow, block_penalty(&hash));
    assert!(scores.is_banned(&bad_pow));
    let size = E::BlockSizeExceeded { size: 2, max: 1 };
    penalize_peer(&mut scores, &oversized, block_penalty(&size));
    assert!(!scores.is_banned(&oversized));
}

/// A sync peer on other rules is disconnected and never banned, like a gossip
/// peer (`blocks_made_under_other_rules_do_not_ban_the_sender`).
#[tokio::test]
async fn sync_blocks_made_under_other_rules_do_not_ban_the_sender() {
    crate::quic_transport::init_crypto_provider();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let peer = listener.local_addr().unwrap();
    let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
    let connecting = dialer
        .connect_with(
            crate::quic_transport::get_or_init_client_config(),
            peer,
            "irondag",
        )
        .unwrap();
    let accepting = async { listener.accept().await.unwrap().await.unwrap() };
    let (connection, _theirs) = tokio::join!(connecting, accepting);
    let connection = connection.unwrap();

    let chain = Arc::new(RwLock::new(Blockchain::new()));
    let network = NetworkManager::new(chain, any);
    network
        .peer_quic_connections
        .lock()
        .await
        .insert(peer, connection.clone());
    let error = crate::error::BlockValidationError::WrongRulesVersion {
        declared: 1,
        expected: 2,
    };
    for _ in 0..20 {
        assert!(!network.penalize_sync_peer(peer, &error).await);
    }
    assert!(connection.close_reason().is_some());
    assert!(!is_peer_banned(&*network.peer_scores.read().await, &peer));
}

/// N-6: a copy of a real block with a transaction body changed and its hash
/// kept carries the real block's hash. It is refused before the chain or the
/// orphan pool sees it, its hash is forgotten and its sender penalized, so the
/// real copy is still accepted and can be stored as an orphan.
#[tokio::test]
async fn a_block_with_a_mangled_transaction_body_does_not_shadow_the_real_one() {
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let real = mined_block(&miner, StreamType::StreamA, 1);
    let mut mangled = real.clone();
    mangled.transactions[0].fee += 1;
    assert_eq!(mangled.hash, mangled.calculate_hash());
    assert!(matches!(
        Blockchain::check_block(mangled.clone(), &Default::default()),
        Err(crate::error::BlockValidationError::InvalidTransactionHash { index: 0, .. })
    ));

    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let liar = SocketAddr::from(([10, 0, 0, 1], 9000));
    let honest = SocketAddr::from(([10, 0, 1, 1], 9000));
    block_seen
        .write()
        .await
        .insert(mangled.hash, Instant::now());
    assert!(check_peer_block(
        &mangled,
        &Default::default(),
        liar,
        &block_seen,
        &peer_scores
    )
    .await
    .is_none());
    assert!(!block_seen.read().await.contains_key(&real.hash));
    assert_eq!(peer_scores.read().await[&liar].invalid_blocks, 1);

    let checked = check_peer_block(
        &real,
        &Default::default(),
        honest,
        &block_seen,
        &peer_scores,
    )
    .await
    .expect("the real copy passes");
    let pool = sync::OrphanPool::new(1000);
    pool.add_orphan(checked, honest).await;
    assert!(pool.is_orphan(&real.hash).await);
}

/// H-2: one peer flooding Stream B blocks gets at most `VERIFY_BUDGET_MAX`
/// hashes recomputed; the rest are dropped without hashing.
#[tokio::test]
async fn stream_b_flood_is_capped_by_the_verify_budget() {
    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let from = SocketAddr::from(([10, 0, 0, 2], 9000));

    for n in 0..100u64 {
        let block = bad_block(n, StreamType::StreamB, 1);
        assert!(
            check_peer_block(&block, &Default::default(), from, &block_seen, &peer_scores)
                .await
                .is_none()
        );
    }
    let mut scores = peer_scores.write().await;
    assert!(scores.by_ip[&from.ip()].budget_at(Instant::now()) < 1.0);
    // Another address keeps its own budget.
    let other = SocketAddr::from(([10, 0, 0, 3], 9000));
    assert!(scores.spend_verify_budget(&other, Instant::now()));
}

/// A Stream B block that passes every cheap check (floor difficulty, a declared
/// hash that meets it, a valid miner signature) but whose hash is made up, so
/// refusing it costs a full Stream B hash.
/// The Stream B pool is one per process, and a block that finds every permit
/// taken is dropped unhashed and unpenalized. A test that fills the pool on
/// purpose and a test that needs its blocks hashed take this lock, so they
/// never run at the same time. Run together, every block of the second test
/// could find the pool full and go unhashed.
static STREAM_B_POOL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn forged_stream_b_block(miner: &crate::pqc::PqAccount, n: u64) -> Block {
    let mut header = BlockHeader::new(
        vec![[7u8; 32].into()],
        n + 1,
        StreamType::StreamB,
        crate::pow::initial_difficulty(StreamType::StreamB),
        1_000_000_000,
    );
    header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
    header.pq_signature = Some(
        miner
            .sign(
                crate::pqc::SignaturePurpose::BlockHeader,
                &header.calculate_signing_hash(),
            )
            .expect("ML-DSA signing"),
    );
    Block::with_hash(header, vec![], Hash([0u8; 32]))
}

/// 50 peers each push forged Stream B blocks at once. Every block is refused,
/// no check waits forever, and hashing never uses more buffers than the pool
/// has workers: blocks that find every permit taken are dropped unhashed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_peers_flooding_stream_b_cannot_outgrow_the_pool() {
    let _pool = STREAM_B_POOL_TESTS.lock().await;
    let pool = crate::pow::stream_b_pool();
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let block_seen = Arc::new(RwLock::new(HashMap::new()));
    let peer_scores = Arc::new(RwLock::new(PeerScores::default()));
    let jobs_before = pool.stats().jobs;

    let mut peers = tokio::task::JoinSet::new();
    for peer in 0..50u64 {
        let blocks: Vec<Block> = (0..4)
            .map(|i| forged_stream_b_block(&miner, peer * 4 + i))
            .collect();
        let (block_seen, peer_scores) = (block_seen.clone(), peer_scores.clone());
        let from = SocketAddr::from(([10, 1, 0, peer as u8], 9000));
        peers.spawn(async move {
            for block in blocks {
                block_seen.write().await.insert(block.hash, Instant::now());
                let checked =
                    check_peer_block(&block, &Default::default(), from, &block_seen, &peer_scores)
                        .await;
                assert!(checked.is_none(), "a forged block passed");
            }
        });
    }
    let all_done = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        while let Some(peer) = peers.join_next().await {
            peer.expect("peer task");
        }
    })
    .await;
    assert!(all_done.is_ok(), "a peer's check never finished");

    assert_eq!(crate::pow::stream_b_buffers_allocated(), pool.size());
    assert!(
        pool.stats().jobs > jobs_before,
        "no forged block was hashed"
    );
    // Every hashed block was a bad proof of work: its sender is banned.
    let scores = peer_scores.read().await;
    assert!(scores.values().any(|s| s.banned_until.is_some()));
}

/// `check_peer_block` for a block the test expects to pass. The Stream B pool is
/// shared by every test in the process, and a flood test fills it on purpose; a
/// full pool drops the block unchecked. So wait for a free permit before each
/// try, and try again only when the pool's drop count shows a drop. 60 tries
/// stay inside the peer's verify budget of 64.
async fn check_peer_block_when_pool_free(
    block: &Block,
    from: SocketAddr,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) -> Option<CheckedBlock> {
    let pool = crate::pow::stream_b_pool();
    for _ in 0..60 {
        drop(pool.permit().await);
        let dropped = pool.stats().dropped;
        let checked =
            check_peer_block(block, &Default::default(), from, block_seen, peer_scores).await;
        if checked.is_some() || pool.stats().dropped == dropped {
            return checked;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    None
}

/// A block mined at its stream's floor difficulty and signed, as a miner sends it.
pub(super) fn mined_block(miner: &crate::pqc::PqAccount, stream: StreamType, n: u64) -> Block {
    let mut header = BlockHeader::new(
        vec![[7u8; 32].into()],
        n + 1,
        stream,
        crate::pow::initial_difficulty(stream),
        1_000_000_000,
    );
    header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
    let txs = vec![
        Transaction::new([1u8; 20], [2u8; 20], 1, 1, n),
        Transaction::new([3u8; 20], [4u8; 20], 1, 1, n),
    ];
    let mut block = Block::new(header, txs);
    while !crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
        block.header.nonce += 1;
        block.hash = block.calculate_hash();
    }
    block.header.pq_signature = Some(
        miner
            .sign(
                crate::pqc::SignaturePurpose::BlockHeader,
                &block.header.calculate_signing_hash(),
            )
            .expect("ML-DSA signing"),
    );
    block
}

/// A Stream A child of `parent` on `chain`, sealed as a miner would: the
/// consensus difficulty and work, a nonce that meets it, and a signature.
/// `extra_work` makes the committed work wrong, which only the chain can tell.
pub(super) fn sealed_child(
    chain: &Blockchain,
    parent: Hash,
    number: u64,
    timestamp: u64,
    extra_work: u128,
) -> Block {
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let stream = StreamType::StreamA;
    let parents = vec![parent];
    let difficulty = chain
        .expected_difficulty(&parents, stream)
        .expect("parent known");
    let work = chain
        .expected_cumulative_work(&parents, stream, difficulty)
        .expect("parent known");
    let mut header = BlockHeader::new(parents, number, stream, difficulty, 1_000_000_000);
    header.timestamp = timestamp;
    header.cumulative_work = work + extra_work;
    header.state_root = chain
        .expected_state_root(&header.parent_hashes)
        .expect("parent applied");
    header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
    let mut block = Block::new(header, vec![]);
    while !crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
        block.header.nonce += 1;
        block.hash = block.calculate_hash();
    }
    block.header.pq_signature = Some(
        miner
            .sign(
                crate::pqc::SignaturePurpose::BlockHeader,
                &block.header.calculate_signing_hash(),
            )
            .expect("ML-DSA signing"),
    );
    block
}

/// A sync peer that claims the heaviest chain there is and serves `pages`, the
/// last one over and over, each after `wait`. Records whether mining was paused
/// at each request.
struct ClaimingPeer {
    mining: Arc<crate::mining::MiningManager>,
    pages: Vec<Vec<Block>>,
    wait: std::time::Duration,
    paused: std::sync::Mutex<Vec<bool>>,
    /// `eth_syncing`'s numbers at each request.
    progress: std::sync::Mutex<Vec<Option<(u64, u64)>>>,
}

#[async_trait::async_trait]
impl sync::SyncTransportOps for ClaimingPeer {
    async fn get_peer_tip(
        &self,
    ) -> Result<Option<(Hash, u128)>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Some((Hash([9; 32]), u128::MAX)))
    }

    async fn download_blocks_after(
        &self,
        _locator: &[Hash],
        _offset: u64,
        _max: u32,
    ) -> Result<Vec<Block>, Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::sleep(self.wait).await;
        let page = {
            let mut paused = self.paused.lock().unwrap();
            paused.push(self.mining.is_syncing());
            self.progress
                .lock()
                .unwrap()
                .push(self.mining.sync_progress());
            paused.len().min(self.pages.len())
        };
        match page {
            0 => Err("hung up".into()),
            page => Ok(self.pages[page - 1].clone()),
        }
    }

    fn peer_description(&self) -> String {
        "test peer".to_string()
    }

    fn peer_ip(&self) -> IpAddr {
        IpAddr::from([127, 0, 0, 1])
    }
}

/// A chain holding a genesis block old enough for `count` more, and that block.
async fn chain_with_genesis(count: u64) -> (Blockchain, Block) {
    let stream = StreamType::StreamA;
    let mut chain = Blockchain::new();
    let mut header = BlockHeader::new(
        vec![],
        0,
        stream,
        crate::pow::initial_difficulty(stream),
        1_000_000_000,
    );
    header.timestamp = unix_now_secs() - 60 * (count + 1);
    header.cumulative_work = chain
        .expected_cumulative_work(&[], stream, header.difficulty)
        .expect("no parents");
    let genesis = Block::new(header, vec![]);
    chain.add_block_unchecked(genesis.clone()).await.unwrap();
    chain.set_ready();
    (chain, genesis)
}

/// `count` blocks in a row on `genesis`, a minute apart, from a miner of their own.
async fn blocks_on(genesis: &Block, count: u64) -> Vec<Block> {
    let mut builder = Blockchain::new();
    builder.add_block_unchecked(genesis.clone()).await.unwrap();
    let mut blocks: Vec<Block> = Vec::new();
    for n in 1..=count {
        let parent = blocks.last().map_or(genesis.hash, |b| b.hash);
        let timestamp = genesis.header.timestamp + 60 * n;
        let block = sealed_child(&builder, parent, n, timestamp, 0);
        builder.add_block_for_sync(block.clone()).await.unwrap();
        blocks.push(block);
    }
    blocks
}

/// A chain holding a genesis block, and `count` blocks on it that it lacks.
pub(super) async fn chain_and_next_blocks(count: u64) -> (Blockchain, Vec<Block>) {
    let (chain, genesis) = chain_with_genesis(count).await;
    let blocks = blocks_on(&genesis, count).await;
    (chain, blocks)
}

/// Sync from a peer serving `pages`: the result, whether mining was paused at
/// each request, whether it is still held after, and `eth_syncing`'s numbers at
/// each request.
async fn sync_from_recorded(
    chain: Blockchain,
    pages: Vec<Vec<Block>>,
    wait_secs: u64,
) -> (
    Result<usize, String>,
    Vec<bool>,
    bool,
    Vec<Option<(u64, u64)>>,
) {
    let chain = Arc::new(RwLock::new(chain));
    let mining = Arc::new(crate::mining::MiningManager::new(
        chain.clone(),
        crate::types::Address([9u8; 20]),
    ));
    let peer = ClaimingPeer {
        mining: mining.clone(),
        pages,
        wait: std::time::Duration::from_secs(wait_secs),
        paused: Default::default(),
        progress: Default::default(),
    };
    let result = sync::SyncClient::full_sync_impl(&peer, chain, Some(mining.clone()))
        .await
        .map_err(|e| e.to_string());
    let paused = peer.paused.lock().unwrap().clone();
    let progress = peer.progress.lock().unwrap().clone();
    (result, paused, mining.is_syncing(), progress)
}

async fn sync_from(
    chain: Blockchain,
    pages: Vec<Vec<Block>>,
    wait_secs: u64,
) -> (Result<usize, String>, Vec<bool>, bool) {
    let (result, paused, held, _) = sync_from_recorded(chain, pages, wait_secs).await;
    (result, paused, held)
}

/// A peer cannot stop this node mining by claiming a heavier chain: not by hanging
/// up, which held mining for the retry each time, and not by sending a block this
/// node has every minute, which kept a session, and the pause, open for good.
#[tokio::test]
async fn a_claim_of_more_work_does_not_pause_mining() {
    let (chain, _) = chain_and_next_blocks(0).await;
    let (result, paused, held) = sync_from(chain, vec![], 0).await;
    assert_eq!(result, Err("hung up".to_string()));
    assert_eq!((paused, held), (vec![false], false));

    let (mut chain, blocks) = chain_and_next_blocks(1).await;
    chain.add_block_for_sync(blocks[0].clone()).await.unwrap();
    tokio::time::pause();
    let (result, paused, held) = sync_from(chain, vec![blocks], 60).await;
    assert_eq!(result, Ok(0));
    assert!(paused.len() <= 4, "{} requests", paused.len());
    assert!(!held && !paused.contains(&true));
}

/// Mining does pause for a node that is behind, once the peer's blocks prove it,
/// and resumes when the sync ends.
#[tokio::test]
async fn mining_pauses_for_a_sync_that_adds_blocks() {
    let (chain, blocks) = chain_and_next_blocks(24).await;
    let start = chain.latest_block_number();
    let pages = vec![blocks[..23].to_vec(), blocks[23..].to_vec(), vec![]];
    let (result, paused, held, progress) = sync_from_recorded(chain, pages, 0).await;
    assert_eq!(result, Ok(24));
    assert_eq!((paused, held), (vec![false, false, true], false));
    // While paused, eth_syncing reports the height the session started from and
    // the highest block downloaded; before and after, nothing.
    let highest = blocks.iter().map(|b| b.header.block_number).max().unwrap();
    assert!(highest > start);
    assert_eq!(progress, vec![None, None, Some((start, highest))]);
}

/// Blocks keep mining paused only while they keep coming: after 24 of them, one
/// every 50 s does not, and the pause lapses during a download. A page slower than
/// `SYNC_STALL` ends the session (`a_silent_sync_peer_is_left_after_the_stall_limit`).
#[tokio::test]
async fn a_trickle_of_blocks_does_not_keep_mining_paused() {
    let (chain, blocks) = chain_and_next_blocks(26).await;
    let pages = vec![
        blocks[..24].to_vec(),
        blocks[24..25].to_vec(),
        blocks[25..].to_vec(),
    ];
    tokio::time::pause();
    let (result, paused, held) = sync_from(chain, pages, 50).await;
    assert_eq!(result, Ok(26));
    assert_eq!(paused[..4], [false, true, true, false]);
    assert!(!held && !paused[4..].contains(&true));
}

/// Blocks on a branch lighter than this node's do not pause mining, however many.
#[tokio::test]
async fn a_lighter_branch_does_not_pause_mining() {
    let (mut chain, genesis) = chain_with_genesis(26).await;
    for block in blocks_on(&genesis, 26).await {
        chain.add_block_for_sync(block).await.unwrap();
    }
    let pages = vec![blocks_on(&genesis, 24).await, vec![]];
    let (result, paused, held) = sync_from(chain, pages, 0).await;
    assert_eq!(result, Ok(24));
    assert_eq!((paused, held), (vec![false, false], false));
}

/// N-2: when a block arrives, the orphans it unblocks are added, a chain of
/// them in one call, and an orphan still missing a parent stays in the pool.
/// N-6: an orphan the chain refuses once its parents are in has its hash
/// forgotten as seen, and its sender is penalized.
#[tokio::test]
async fn orphans_resolve_in_chains_and_the_rest_wait() {
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 10_000;
    let stream = StreamType::StreamA;
    let mut builder = Blockchain::new();
    let mut header = BlockHeader::new(
        vec![],
        0,
        stream,
        crate::pow::initial_difficulty(stream),
        1_000_000_000,
    );
    header.timestamp = t0;
    header.cumulative_work = builder
        .expected_cumulative_work(&[], stream, header.difficulty)
        .expect("no parents");
    let genesis = Block::new(header, vec![]);
    builder.add_block_unchecked(genesis.clone()).await.unwrap();
    let mut target = Blockchain::new();
    target.add_block_unchecked(genesis.clone()).await.unwrap();

    // genesis <- b1 <- b2 <- b3 <- x1 <- x2, and `bad`, a child of b1 that
    // commits the wrong work.
    let mut built = Vec::new();
    let mut parent = genesis.hash;
    for n in 1..=5u64 {
        let block = sealed_child(&builder, parent, n, t0 + 60 * n, 0);
        builder.add_block_for_sync(block.clone()).await.unwrap();
        parent = block.hash;
        built.push(block);
    }
    let [b1, b2, b3, _x1, x2] = <[Block; 5]>::try_from(built).unwrap();
    let bad = sealed_child(&builder, b1.hash, 2, t0 + 90, 1);

    let blockchain = RwLock::new(target);
    let pool = sync::OrphanPool::new(1000);
    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let honest = SocketAddr::from(([10, 0, 0, 1], 9000));
    let liar = SocketAddr::from(([10, 0, 0, 2], 9000));

    // Orphans arrive children first; x1 never arrives.
    for (block, from) in [(&x2, honest), (&b3, honest), (&b2, honest), (&bad, liar)] {
        block_seen.write().await.insert(block.hash, Instant::now());
        let checked =
            Blockchain::check_block(block.clone(), &Default::default()).expect("valid alone");
        store_orphan(&pool, &block_seen, checked, from, 0).await;
    }
    assert_eq!(pool.orphan_count().await, 4);

    // Nothing is ready before b1.
    assert_eq!(
        resolve_orphans(&blockchain, &pool, &block_seen, &peer_scores)
            .await
            .len(),
        0
    );
    assert_eq!(pool.orphan_count().await, 4);

    let checked = Blockchain::check_block(b1.clone(), &Default::default()).unwrap();
    assert!(blockchain
        .write()
        .await
        .add_checked_block(checked)
        .await
        .unwrap());
    assert_eq!(
        resolve_orphans(&blockchain, &pool, &block_seen, &peer_scores)
            .await
            .len(),
        2
    );

    let bc = blockchain.read().await;
    assert!(bc.get_block_by_hash(&b2.hash).is_some());
    assert!(bc.get_block_by_hash(&b3.hash).is_some());
    assert!(bc.get_block_by_hash(&bad.hash).is_none());
    assert_eq!(pool.orphan_count().await, 1);
    assert!(pool.is_orphan(&x2.hash).await);

    assert!(!block_seen.read().await.contains_key(&bad.hash));
    assert!(block_seen.read().await.contains_key(&x2.hash));
    let scores = peer_scores.read().await;
    assert_eq!(scores[&liar].invalid_blocks, 1);
    assert!(!scores.contains_key(&honest));
}

/// Orphans pushed out of a full pool are forgotten as seen, so a relay of the
/// same block is not dropped as a duplicate.
#[tokio::test]
async fn evicted_orphans_are_forgotten_as_seen() {
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let pool = sync::OrphanPool::new(2);
    let block_seen = RwLock::new(HashMap::new());
    let from = SocketAddr::from(([10, 0, 0, 1], 9000));
    let blocks: Vec<Block> = (0..3)
        .map(|n| mined_block(&miner, StreamType::StreamA, n))
        .collect();
    for block in &blocks {
        block_seen.write().await.insert(block.hash, Instant::now());
        let checked = CheckedBlock::assume_checked(block.clone());
        store_orphan(&pool, &block_seen, checked, from, 0).await;
    }
    let seen = block_seen.read().await;
    assert!(!seen.contains_key(&blocks[0].hash));
    assert!(seen.contains_key(&blocks[1].hash) && seen.contains_key(&blocks[2].hash));
}

/// N-5: an orphan far ahead of the local tip is not stored and asks for no
/// parents; the same block near the tip is.
#[tokio::test]
async fn orphans_far_from_the_tip_are_not_stored() {
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let pool = sync::OrphanPool::new(1000);
    let block_seen = RwLock::new(HashMap::new());
    let from = SocketAddr::from(([10, 0, 0, 1], 9000));
    let block = mined_block(&miner, StreamType::StreamA, 2_000);
    let checked = CheckedBlock::assume_checked(block.clone());
    assert!(store_orphan(&pool, &block_seen, checked, from, 0)
        .await
        .is_empty());
    assert_eq!(pool.orphan_count().await, 0);

    let checked = CheckedBlock::assume_checked(block.clone());
    let parents = store_orphan(&pool, &block_seen, checked, from, 1_500).await;
    assert_eq!(parents, block.header.parent_hashes);
    assert!(pool.is_orphan(&block.hash).await);
}

/// Relayed blocks travel as compact blocks. Rebuilt, a block must keep its
/// proof-of-work hash, the ID peers know it by, and its transaction order, and
/// pass the same check as the full block. A header hash in place of the ID, or
/// a reordering, fails the check and bans the relay. Here the first
/// transaction comes from the mempool and the second is prefilled.
#[tokio::test]
async fn relayed_compact_block_keeps_its_proof_of_work_hash() {
    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let from = SocketAddr::from(([10, 0, 0, 9], 9000));

    for (n, stream) in [StreamType::StreamA, StreamType::StreamB]
        .into_iter()
        .enumerate()
    {
        let block = mined_block(&miner, stream, n as u64);
        let first = block.transactions[0].clone();
        let mempool_hashes = HashSet::from([first.hash]);
        let message = NetworkMessage::NewCompactBlock {
            compact_block: sync::CompactBlock::from_block(&block, &mempool_hashes),
        };
        let NetworkMessage::NewCompactBlock { compact_block } =
            bincode::deserialize(&bincode::serialize(&message).unwrap()).unwrap()
        else {
            panic!("decoded another message");
        };
        assert_eq!(compact_block.block_hash(), block.hash, "{stream:?} ID");

        assert_eq!(compact_block.short_ids.len(), 1);

        let known = || HashMap::from([(compact_block.short_ids[0], first.clone())]);

        // Without the mempool transaction, nothing is rebuilt.
        assert!(compact_block.to_block(HashMap::new()).is_none());

        // A prefilled position past the end is malformed: nothing rebuilt.
        let mut bad = compact_block.clone();
        bad.prefilled_txs[0].0 = 5;
        assert!(bad.to_block(known()).is_none());

        let rebuilt = compact_block
            .to_block(known())
            .expect("every transaction is known");
        assert_eq!(rebuilt.hash, block.hash, "{stream:?} rebuilt hash");
        let order = |b: &Block| b.transactions.iter().map(|tx| tx.hash).collect::<Vec<_>>();
        assert_eq!(order(&rebuilt), order(&block), "{stream:?} order");
        assert!(
            check_peer_block_when_pool_free(&rebuilt, from, &block_seen, &peer_scores)
                .await
                .is_some(),
            "{stream:?} rebuilt block refused"
        );
    }
    assert!(peer_scores
        .read()
        .await
        .get(&from)
        .is_none_or(|s| s.banned_until.is_none()));
}

#[test]
fn verify_budget_refills_over_time() {
    let mut limits = IpLimits::default();
    let start = limits.verify_budget_at;
    for _ in 0..VERIFY_BUDGET_MAX as usize {
        assert!(limits.spend_verify_budget(start));
    }
    assert!(!limits.spend_verify_budget(start));
    let later = start + std::time::Duration::from_secs_f64(2.0 / VERIFY_BUDGET_PER_SEC);
    assert!(limits.spend_verify_budget(later));
    assert!(limits.spend_verify_budget(later));
    assert!(!limits.spend_verify_budget(later));
}

/// One address can have only so many SQIsign checks run for its gossip: the
/// budget holds 50 of them and refills about 10 a second.
#[test]
fn signature_budget_bounds_sqisign_checks() {
    let sqisign =
        crate::pqc::PqAccountType::SqiSign3.verification_gas() - crate::pqc::SIGNATURE_GAS_IN_BASE;
    let mut limits = IpLimits::default();
    let start = limits.signature_budget_at;
    for _ in 0..50 {
        assert!(limits.spend_signature_budget(sqisign, start));
    }
    assert!(!limits.spend_signature_budget(sqisign, start));
    assert!(limits.worth_keeping(start));
    let later = start + std::time::Duration::from_secs(1);
    for _ in 0..10 {
        assert!(limits.spend_signature_budget(sqisign, later));
    }
    assert!(!limits.spend_signature_budget(sqisign, later));
}

/// N-4: a ban outlasts the connection. Closing a connection drops its score,
/// yet the same address is still refused, from its old port or a new one, and
/// its messages are dropped. Another address is not affected.
#[test]
fn ban_outlasts_the_connection_and_its_port() {
    let mut scores = PeerScores::default();
    let first = SocketAddr::from(([10, 0, 0, 9], 9000));
    penalize_peer(&mut scores, &first, PenaltyReason::InvalidProofOfWork);
    assert!(is_peer_banned(&scores, &first));

    // What closing the connection does (`cleanup_peer_state_on_error`).
    scores.remove(&first);
    let new_port = SocketAddr::from(([10, 0, 0, 9], 9001));
    assert!(is_peer_banned(&scores, &first));
    assert!(is_peer_banned(&scores, &new_port));
    assert!(!check_peer_rate_limit(&mut scores, &new_port));

    let other = SocketAddr::from(([10, 0, 0, 10], 9000));
    assert!(!is_peer_banned(&scores, &other));
    assert!(check_peer_rate_limit(&mut scores, &other));
}

/// More gossiped transactions than `MAX_MESSAGES_PER_MINUTE` do not ban the
/// peer relaying them: they take from their own budget, and past it they are
/// dropped until it refills. Other messages still count toward the message
/// limit and ban past it.
#[test]
fn gossiped_transactions_have_their_own_budget_and_no_ban() {
    let mut scores = PeerScores::default();
    let relay = SocketAddr::from(([10, 0, 0, 12], 9000));
    let now = Instant::now();
    let tx = NetworkMessage::NewTransaction {
        transaction: Transaction::new(
            crate::types::Address([1u8; 20]),
            crate::types::Address([2u8; 20]),
            1,
            1,
            0,
        ),
    };
    let burst = TX_GOSSIP_MAX as usize;
    assert!(burst as u64 > MAX_MESSAGES_PER_MINUTE);
    for _ in 0..burst {
        assert!(admit_message(&mut scores, &relay, &tx, now));
    }
    assert!(!admit_message(&mut scores, &relay, &tx, now));
    assert!(!is_peer_banned(&scores, &relay));
    let later = now + std::time::Duration::from_secs(1);
    assert!(admit_message(&mut scores, &relay, &tx, later));

    let ping = NetworkMessage::Ping { nonce: 1 };
    for _ in 0..MAX_MESSAGES_PER_MINUTE {
        assert!(admit_message(&mut scores, &relay, &ping, later));
    }
    assert!(!admit_message(&mut scores, &relay, &ping, later));
    assert!(is_peer_banned(&scores, &relay));
    assert!(!admit_message(&mut scores, &relay, &tx, later));
}

/// N-4: the offense count belongs to the address, so a repeat offender on a
/// new port gets the next, longer ban instead of a first one.
#[test]
fn repeat_offender_on_a_new_port_gets_a_longer_ban() {
    let mut scores = PeerScores::default();
    let first = SocketAddr::from(([10, 0, 0, 11], 9000));
    penalize_peer(&mut scores, &first, PenaltyReason::InvalidProofOfWork);
    scores.remove(&first);

    let second = SocketAddr::from(([10, 0, 0, 11], 9001));
    let before = Instant::now();
    penalize_peer(&mut scores, &second, PenaltyReason::InvalidProofOfWork);
    let score = &scores[&second];
    assert_eq!(score.offense_count, 2);
    assert!(score.banned_until.unwrap() >= before + ban_duration_for_offense(2));
}

/// N-4: connections from one address share its Stream B budget, so opening
/// more of them buys no more hashing.
#[test]
fn connections_from_one_address_share_the_verify_budget() {
    let mut scores = PeerScores::default();
    let now = Instant::now();
    let first = SocketAddr::from(([10, 0, 0, 12], 9000));
    for _ in 0..VERIFY_BUDGET_MAX as usize {
        assert!(scores.spend_verify_budget(&first, now));
    }
    for port in 9001..9010 {
        let next = SocketAddr::from(([10, 0, 0, 12], port));
        assert!(!scores.spend_verify_budget(&next, now));
    }
}

/// Per-address limits are dropped once there is nothing to remember: no ban,
/// no recent ban, and a full budget.
#[test]
fn ip_limits_are_forgotten_when_nothing_is_left() {
    let mut scores = PeerScores::default();
    let now = Instant::now();
    let banned = SocketAddr::from(([10, 0, 0, 13], 9000));
    let spender = SocketAddr::from(([10, 0, 0, 14], 9000));
    scores.ban(&banned, "test".to_string(), now);
    assert!(scores.spend_verify_budget(&spender, now));

    scores.prune_ips(now);
    assert_eq!(scores.by_ip.len(), 2);

    // The budget is full again after a second; the offense count is kept for
    // `OFFENSE_MEMORY` after the ban ends.
    let refilled = now + std::time::Duration::from_secs(2);
    scores.prune_ips(refilled);
    assert!(scores.by_ip.contains_key(&banned.ip()));
    assert!(!scores.by_ip.contains_key(&spender.ip()));

    let forgotten = now + ban_duration_for_offense(1) + OFFENSE_MEMORY;
    scores.prune_ips(forgotten);
    assert!(scores.by_ip.is_empty());
}

/// D-3: per-IP limits key IPv4 as is, IPv4-mapped IPv6 as IPv4, and other
/// IPv6 by its /64.
#[test]
fn peer_ip_key_groups_ipv6_by_64() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(peer_ip_key(ip("10.0.0.1")), ip("10.0.0.1"));
    assert_ne!(peer_ip_key(ip("10.0.0.1")), peer_ip_key(ip("10.0.0.2")));
    assert_eq!(peer_ip_key(ip("::ffff:10.0.0.1")), ip("10.0.0.1"));
    assert_eq!(
        peer_ip_key(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
        ip("2001:db8:1:2::")
    );
    assert_eq!(
        peer_ip_key(ip("2001:db8:1:2::1")),
        peer_ip_key(ip("2001:db8:1:2:ffff::9"))
    );
    assert_ne!(
        peer_ip_key(ip("2001:db8:1:2::1")),
        peer_ip_key(ip("2001:db8:1:3::1"))
    );
}

/// D-3: an IPv6 peer cannot escape a ban or refill its budget by moving to
/// another address in its /64. A peer in the next /64 is unaffected.
#[test]
fn addresses_in_one_ipv6_64_share_bans_and_budgets() {
    let mut scores = PeerScores::default();
    let now = Instant::now();
    let at = |s: &str| SocketAddr::new(s.parse().unwrap(), 9000);

    scores.ban(&at("2001:db8:1:2::1"), "test".to_string(), now);
    assert!(scores.is_banned(&at("2001:db8:1:2::abcd")));
    assert!(!scores.is_banned(&at("2001:db8:1:3::1")));

    for _ in 0..VERIFY_BUDGET_MAX as usize {
        assert!(scores.spend_verify_budget(&at("2001:db8:5:6::1"), now));
    }
    assert!(!scores.spend_verify_budget(&at("2001:db8:5:6::2"), now));
    assert!(scores.spend_verify_budget(&at("2001:db8:5:7::1"), now));
}

/// A gossiped block counts as novel for its sender only once it passes the check.
/// A refused block earns nothing, and neither does a Stream B block dropped
/// unchecked because the sender's verify budget is spent, however often it is
/// resent. (A refused block is sent once: `MAX_INVALID_BLOCKS` of them ban.)
#[tokio::test]
async fn only_a_block_that_passes_counts_as_novel() {
    let block_seen = RwLock::new(HashMap::new());
    let peer_scores = RwLock::new(PeerScores::default());
    let from = SocketAddr::from(([10, 0, 2, 1], 9000));
    peer_scores.write().await.entry(from).or_default();

    let oversized = bad_block(1, StreamType::StreamA, 0);
    assert!(check_gossip_block(
        &oversized,
        &Default::default(),
        from,
        &block_seen,
        &peer_scores
    )
    .await
    .is_none());
    assert_eq!(peer_scores.read().await[&from].novel_blocks, 0);

    let unchecked = bad_block(2, StreamType::StreamB, 1);
    {
        let mut scores = peer_scores.write().await;
        let now = Instant::now();
        let mut spent = 0;
        while scores.spend_verify_budget(&from, now) {
            spent += 1;
            assert!(spent < 10_000, "the verify budget never ran out");
        }
    }
    for _ in 0..20 {
        assert!(check_gossip_block(
            &unchecked,
            &Default::default(),
            from,
            &block_seen,
            &peer_scores
        )
        .await
        .is_none());
    }
    {
        let scores = peer_scores.read().await;
        assert_eq!(scores[&from].novel_blocks, 0);
        assert!(!is_peer_banned(&scores, &from));
    }

    let miner = crate::pqc::PqAccount::new_ml_dsa_87();
    let good = mined_block(&miner, StreamType::StreamA, 3);
    assert!(
        check_gossip_block(&good, &Default::default(), from, &block_seen, &peer_scores)
            .await
            .is_some()
    );
    assert_eq!(peer_scores.read().await[&from].novel_blocks, 1);
}
