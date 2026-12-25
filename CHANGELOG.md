# IronDAG Blockchain - Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **The desktop wallet suggests a fee.** The send screen fills in the node's gas price times the gas your key type and recipient need. You can type another fee, and the wallet doesn't suggest one above 1 IDAG.
- **Fork 6 starts at block 1,000,000.** The height was set on 24 December 2026 with the chain near 253,700, so it is about 34 days ahead at 21,600 numbers a day (around 27 January 2027). From that block on, transactions declare the gas their data needs (TX-15), the miner signs the block hash (HDR-4) and value sent to a contract runs its code (EVM-6). A node without this height stops following the chain there and updated peers disconnect it, even if it already knows Fork 5. Update before then. `irondag_getNetworkHealth` lists both heights under `forks`.
- **Desktop wallet 0.2.2.** It suggests a fee on the send screen, its log picker lists the running nodes, and its window opens at its last size (see below). Keys, backups and saved wallets are the same as in 0.2.1.
- **Desktop wallet 0.2.1.** It is the wallet to have before Fork 6: it declares the gas a transfer to a contract needs (see below). The installers don't contain a node, so a local node needs an `irondagd` with the Fork 6 height placed next to the app.
- **From Fork 6 on, value sent to a contract runs its code (EVM-6).** Below Fork 6 a transfer without data to a contract moves the value and runs nothing, so a contract can't refuse it. From the height it runs the contract's code, as on Ethereum, and a transfer whose gas doesn't cover the code fails and pays for its gas. `eth_estimateGas` and gRPC v2 `EstimateGas` simulate such a transfer once the next block is under Fork 6.
- **From Fork 6 on, the miner signs the block hash (HDR-4).** The block hash commits every header field and the transactions, so the miner's signature then covers the whole block, including `hash_version`. It uses a new signature context, `IronDAG-block-v2`. Blocks below the Fork 6 height keep today's signing hash.
- **From Fork 6 on, a block's transactions declare the gas their data needs (TX-15).** The mempool already refuses a transaction whose gas limit is below its intrinsic gas plus its signature surcharge. From the Fork 6 height a block holding one is invalid too, so the gas a block declares, which sets the next base fee, follows the bytes it carries.
- **The fork schedule takes a second fork.** Fork 6 has its own `hash_version` (0x03), handshake bit (11) and rehearsal flag, `--fork6-height`, which needs `--fork5-height` at or below it and is refused on chain 11569. `irondag_getNetworkHealth` lists each fork that has a height.
- **Fork 5 starts at block 525,000.** The height was set on 22 December 2026 with the chain near 219,500, about 14 days ahead at 21,600 numbers a day. A node from before this release keeps the era-4 rules, so at that block it stops following the chain and updated peers disconnect it. Update before then. `irondag_getNetworkHealth` reports the height under `forks` and counts connected peers that don't know the fork in `peers_not_ready`.
- **Risk, forensics and security policy replies say they are experimental.** The node never feeds the risk scorer or the forensic index chain data, so they answer from empty state, and policies are kept in memory and checked only on request. The twelve RPC methods of these services now add `"experimental": true` to their replies, and the whitepaper, the technical proof sheet, the RPC reference and the wiki say so instead of describing them as working.
- **Consensus changes can start at a block number (Fork 5 at block 525,000).** A block's number picks its rules, so a change no longer needs a genesis restart. Fork 5 starts at block 525,000; blocks below it stay under the era-4 rules. Blocks from it on declare `hash_version` 0x02, nodes tell each other they know the fork, and a node past the height disconnects outdated peers without banning them. A node updated late removes the blocks it stored under the old rules when it starts. `--fork5-height` rehearses the fork on a private chain and is refused on chain 11569. `irondag_getNetworkHealth` adds `forks`, `peers_not_ready`, `peers_on_newer_rules` and the refusal reason `rules_version`.
- **Fork 5 rule: difficulty of a stream that has few blocks or none (from block 525,000).** The difficulty window becomes the stream's last 61 blocks however far back they are. Today the search stops after 488 blocks of both streams, so a stream that was quiet for that long starts again at its minimum difficulty. In its place, a stream with no block for 300 seconds of median time past gets easier in steps: its difficulty halves every 20 seconds, down to the minimum. The base fee follows the newest block of the same window. SPEC DAA-5 has the formula.
- **Fork 5 rule: no unused signature fields (from block 525,000).** A block is invalid if one of its transactions fills a classical signature field beside its post-quantum signature. Nothing reads those bytes, and no gas is charged for them. The mempool refuses such a transaction already, and wallets leave the fields empty. SPEC TX-13.
- **Minimum gas limit of 21,000: in the mempool now, in blocks from Fork 5 on (block 525,000).** An ML-DSA-65 transfer could declare less gas than it costs and pay for only that much. The mempool now refuses any transaction that declares less than 21,000 gas, and from the fork height on a block holding one is invalid. The other signature types already had to declare 21,000 plus their surcharge. SPEC TX-14.
- **Fork 5 rule: data sent to a plain address (from block 525,000).** A transaction with data to an address that holds no contract was skipped: no value moved and nothing was paid. From the fork height on it runs as on Ethereum: the value moves and the sender pays 21,000 gas plus the data. The same goes for a precompile called directly. SPEC EVM-7.
- **Fork 5 rule: GASPRICE is the price paid (from block 525,000).** For a signature type with a gas surcharge (ML-DSA-87, SQIsign), a contract that read GASPRICE could see more than the sender paid per gas. From the fork height on it sees the price paid. What the sender is charged does not change. SPEC EVM-8.
- **Fork 5 rule: a merged block needs the right state root to be paid (from block 525,000).** A merged block that declares a wrong state root mints nothing: it gets no reward, its share of the fees is burned, and its transactions still apply. The same goes for a block whose selected parent is more than 80 applied blocks off the merging block's chain. This was already in the releases that carry the Fork 5 height, but missing from this list and from the spec. The node's own miner declares the right root, so a miner that uses it has nothing to change. SPEC RWD-4.
- **Desktop wallet: a transfer to a contract declares the gas its code needs.** From Fork 6 on, value sent to a contract runs the contract's code (EVM-6), so a transfer that declares only a plain transfer's gas would fail and pay for it. Before signing, the wallet asks the node for the recipient's code; when there is some, it asks `eth_estimateGas` and declares that estimate with its own scheme's signature surcharge in place of ML-DSA-87's. A plain account still gets the scheme's fixed transfer gas, and below Fork 6 the node's estimate for a contract is the plain one, so nothing changes until the height. The fee entered must still cover the gas declared.

### Changed (era 4)
- **Desktop wallet: new keys are ML-DSA-87.** "Create New Wallet" makes an ML-DSA-87 key (`ml-dsa-87`), the scheme block headers use. ML-DSA-65 keys still load and sign, and a backup with no scheme prefix is still read as ML-DSA-65; `create_new_key` with no scheme gives ML-DSA-87. An ML-DSA-87 transfer declares 27,000 gas (21,000 plus the node's 6,000 surcharge). A keystore holding an ML-DSA-87 key does not open in a wallet build from before this change. Needs a node from era 4.
- **Consensus and peer protocol change (era 4): block headers and node identities move to ML-DSA-87.** ML-DSA-87 (FIPS 204, NIST category 5) is the signature in NSA's CNSA 2.0 suite. It is a new transaction account type (`PqAccountType::MlDsa87`, witness byte 4, address tag `ML-DSA-87`); ML-DSA-65 stays accepted for transactions. Block headers and P2P node identities accept ML-DSA-87 only, and the miner and node keys are ML-DSA-87. A `node_pq_key` seed saved before reads as an ML-DSA-87 key, so every node gets a new ID: update pinned `NODE_ID@IP:PORT` peers from the startup log. The ALPN is `irondag/6` and the peer auth message limit 12 KiB. Genesis allocations accept ML-DSA-87 keys, and `genesis_alloc --scheme ml-dsa-87` signs one (the default stays ml-dsa-65, the scheme of existing wallet seeds). ML-DSA-87 transactions pay 16,000 verification gas, 6,000 above the base, priced at its measured ratio to ML-DSA-65 (1.58 times on the reference machine). NIST's ACVP vectors now cover ML-DSA-87 as well (70 cases, same trim as ML-DSA-65), with key generation through `PqAccount::from_ml_dsa_87_seed`. The BN254 precompiles are now listed beside `ecrecover` as not quantum resistant (threat model D10).
- **Peer protocol change (era 4): P2P TLS uses ML-KEM-1024 and AES-256-GCM only.** The key exchange is plain ML-KEM-1024 (FIPS 203, NIST category 5) instead of the X25519MLKEM768 hybrid, and the only cipher suite is TLS_AES_256_GCM_SHA384, the CNSA 2.0 profile. A peer offering only X25519MLKEM768, a classical group, AES-128-GCM or ChaCha20-Poly1305 fails the handshake. QUIC Initial packets keep AES-128-GCM, as RFC 9001 requires (their keys are public). There is no longer an X25519 layer under ML-KEM. Optional RPC TLS is unchanged. Same ALPN, `irondag/6`, as the ML-DSA-87 change in this era.

### Fixed
- **Peers: a block is asked for once.** A node that can't rebuild an announced block from its pool asked every peer that announced it for a full copy. It now asks the first, and the others only if the block isn't here after 2 seconds.
- **The desktop log picker lists the nodes that are running.** It was filled once when the Dashboard opened, so a node started after that was missing and a stopped one stayed.
- **The desktop window opens at its last size.** The app saved the size at every resize and never used it. The window now opens at that size, centered and no larger than the screen.
- **Startup: a node with its own RPC API key no longer prints another one.** With `--rpc-api-key`, `IRONDAG_API_KEY` or `rpc_api_key` set, the node still printed a random "RPC API KEY" at startup that it never used. It now prints a key only when it made one. Which key it accepts does not change.
- **Mining: a full block holds as many transactions as fit.** When the waiting transactions were over the 4 MiB block limit, the miner worked out how many to keep from their average size, so small ones queued ahead of large ones left the block partly empty. It now adds up their sizes one by one. It also no longer computes a block hash for each size it tries, which on Stream B was a full Argon2d hash.
- **Explorer: the DAG page fills its window again, and a block shows all its parents.** The node lists its newest 25 blocks per stream since the cheaper RPC reads below, but the explorer still counted on 100, so the windows of 50 and 100 stopped at 25. A window longer than the node's list now loads the older blocks by number, and the blocks merged beside them by hash, at a pace inside the node's per-visitor limit: about 13 seconds for 50 blocks a stream. The block page listed one parent of a block that has several; it now lists them all.
- **RPC: block gas, snapshots and connections behind a proxy.** `gasUsed` in block replies and `gasUsedRatio` in `eth_feeHistory` now come from the receipts. They counted every transfer as 21,000 and every contract call as its whole gas limit, so an ML-DSA-87 transfer showed 21,000 in its block and 27,000 in its receipt. `irondag_createSnapshot` saves contract code and storage, which it left out before. The limit of 16 open RPC connections per address no longer applies to `--rpc-trusted-proxy`, whose address stands for every visitor behind it, and the explorer's nginx config holds each visitor to 16 calls at once instead.
- **Startup: a bad `--peer` or `--quic-idle-timeout` stops the node.** A `--peer` that isn't `IP:PORT` or `NODE_ID@IP:PORT` was logged and skipped, and an idle timeout that isn't a number from 5 to 300 left the default of 30 seconds in place.
- **Startup: genesis balances and stored blocks are not lost to a crash or a read error.** A new node stored the genesis block first and then wrote each genesis allocation separately, so a crash in between left a chain whose allocations later starts never wrote. The allocations are now checked in full and written in one batch before the block: a crash before the block leaves a store the next start treats as new, and one after it is finished by the usual startup repair. The stored state is the same as before, since genesis pays no reward and holds no transactions. The checks for an empty store (`has_blocks_in_storage`, and the one that decides whether a database is new when it opens, so takes this build's network era and storage format without a check) skipped entries they could not read, so a read error could make a node with a stored chain create a new genesis. A read error now stops the node with a message.
- **Sync: a bounded locator walk, and a slow peer no longer holds up the round.** To serve a sync page, a node walked its selected chain back from its tip until it met a hash from the peer's locator, all the way to genesis if none matched, on every page. Scores fall along the selected chain, so the walk now stops below the lowest score of a locator block the node holds, and does not start if it holds none. A syncing node ended a session after 120 s without a new block, but checked only between pages, and a page could take up to 240 s to arrive. A session now ends after 60 s without a new block (`SYNC_STALL`), waiting for a page included, and the round moves to the next peer. It ends normally, like a session of pages this node already has, so a slow peer can't keep mining paused.
- **Signature checks no longer hold the chain lock.** The mempool checked a transaction's post-quantum signature while holding a read lock on the chain, so a block waiting for the write lock waited for the check too, and the check ran on an async worker. It now copies the chain ID and signature settings, lets go of the lock and checks on a blocking thread, at most one check per CPU at a time. `irondag_sendRawTransaction`, `eth_sendRawTransaction`, a signed `eth_sendTransaction` and gRPC v2's `SendRawTransaction` no longer check the signature themselves before passing the transaction to the mempool, so each transaction is checked once, after the cheap checks. A bad signature now comes back as the mempool's refusal: `-32603` "Failed to add transaction: ..." in JSON-RPC instead of `-32000`, and `INVALID_ARGUMENT` in gRPC v2, where any mempool refusal was `INTERNAL` before.
- **Deploy and CI hardening.** `deploy/public-testnet/stall-ping.sh` no longer reads or sends the RPC API key (the method it calls is public) and passes the Healthchecks.io ping URL to curl on stdin, so it no longer shows in the host's process list. The explorer's nginx config counts an IPv6 visitor by its /64 for the RPC rate limit; an IPv4 visitor is still counted by its address. The Windows and macOS release builds use `--locked`, as the Linux build already did. The Docker workflow builds pull requests in a job without `packages: write`, and a tag builds its image without the build cache. The coverage job installs cargo-llvm-cov 0.9.4 instead of whatever is newest.
- **Config checks at start.** A static RPC API key (`--rpc-api-key`, `IRONDAG_API_KEY` or `rpc_api_key`) needs at least 32 characters; an empty or short key stops the node, where an empty one was accepted before. The config file's `data_dir`, `genesis_file`, `tls_cert` and `tls_key` may still be absolute, but an empty one stops the node, and `db_cache_mb` must be between 1 and 65536 (the command line already refused 0; a huge value overflowed). A P2P port above 65525 with no `--http-api-port` stops the node with a message instead of overflowing when the HTTP API port (port plus 10) is derived. The same checks run whether a value came from the command line or the config file.
- **Cheaper RPC reads.** `irondag_getBlocksByStream` returns at most 25 blocks (100 before) and copies each once. `eth_getBalance` and `eth_getTransactionCount` wait for the chain at most as long as other reads, instead of without limit. `irondag_createSnapshot` lets go of the chain before compressing and writing the file, and `irondag_listSnapshots` reads only each file's metadata instead of loading the whole snapshot. `irondag_getTimeLockedTransactions` looks through the last 10,000 blocks and returns at most 1,000 transactions (it read every block held), `irondag_getAddressTransactions` returns at most 500, and a node holds at most 1,000 security policies. `eth_call` and `eth_estimateGas` run with the node's chain ID, so `CHAINID` in a call matches `eth_chainId` (it gave 11569 on every chain), and a call whose client gives up keeps its EVM slot until the run ends.
- **RPC server limits.** An address may hold 16 open RPC connections (an IPv6 /64 counts as one address; loopback, where a local reverse proxy connects from, is not counted), within the 256 in all. A request body is read as it arrives instead of being allocated in full from its `Content-Length`, and a request without the API key, which can only call the public reads, may send 64 KiB within 10 s (1 MiB within 30 s with the key). JSON-RPC needs `POST` with `Content-Type: application/json` (415 otherwise, 405 for other methods, 404 for an unknown `GET` path), `OPTIONS` and `GET` are answered without reading a body, and a node listening on loopback answers only a `Host` of `localhost` or a loopback address (403 otherwise).
- **Desktop wallet: the saved key is not saved again under a new password.** `create_keystore` sealed whatever key was loaded under the password it was given, with no check, so an unlocked wallet's key could be put under a new password without the current one; signing and `export_private_key` then accepted the new password. It now refuses the key the keystore already holds and points to Change password, which needs the current password. A new or imported key is saved as before, with the old keystore kept as a backup. The unused opener plugin (`tauri-plugin-opener`, `opener:default`) is removed, so the wallet's window can no longer open URLs or files in other programs.
- **Desktop wallet: release builds run only the node next to the app, and node URLs are stored in normal form.** To start a node, every build looked up to six folders above the working folder for `irondag-blockchain/target/*/irondagd` and ran it if found. Only debug builds look for a repository checkout now; a release build runs `irondagd` from the app's own folder. A node URL is stored as parsed, so `HTTP://127.0.0.1:8546` becomes `http://127.0.0.1:8546`, and whether a call skips the system proxy is decided from the parsed scheme. Before, a local URL typed in capitals went through the proxy with its API key.
- **Desktop wallet: CSV export quotes every field.** Fields were joined with commas as they came from the node, so a comma or quote in one broke the row, and a value starting with `=`, `+`, `-` or `@` would run as a formula when the file was opened in a spreadsheet. Every field is now quoted with inner quotes doubled, and a field starting with one of those characters, a tab or a carriage return gets a leading `'`. The README now says that nodes started from the app share one API key, made when the app starts; it said each got its own.
- **Peer pinning covers inbound connections, and a node no longer connects to itself.** A pinned peer's node ID was checked only on this node's own dials. An inbound connection from a pinned address that proves another node ID is now closed before it is recorded (code 5), so it can't take the place of the pinned connection. A connection whose peer proves this node's own node ID is closed in either direction (code 8), and the node no longer dials its own configured public or advertised address. One IPv4 address now holds at most 4 connections (code 9 for a refused inbound one); loopback is exempt, as for the /16 limit.
- **The mempool takes a transaction only if its gas limit covers its data, and draws by what a transaction pays per gas.** A transaction with data could declare little more than a transfer's gas, so the gas a block declared, which sets the next base fee, did not follow the bytes it carried. The pool now refuses a transaction whose gas limit is below its intrinsic gas (Shanghai schedule) plus its signature surcharge, and one whose `max_priority_fee_per_gas` is above its `max_fee_per_gas`. Templates draw from the pool, and the fee-based ordering policies sort, by the tip a transaction can pay per gas (capped by its fee and `max_fee_per_gas`) instead of its total fee or an uncapped priority fee. This is mempool policy only: blocks from other nodes are checked under the same rules as before.
- **Bad compact blocks and synced blocks cost their sender.** A compact block's transactions were looked up in the pool before any check of its header, and a compact or synced block refused when added left its sender's score alone; only a full gossiped block was penalized. A compact block now passes the checks that need only its header (stream, rules version, difficulty floor, proof of work on the declared hash) before the lookup, and a compact or synced block refused when added penalizes its sender and has its hash forgotten, as a full block does. A block on a branch too deep to switch to is still refused without a penalty.
- **A peer list is read only when this node asked for it.** A node read every `Peers` message in full and queued each new address to dial, whether or not it had sent `RequestPeers`. A peer could keep sending lists of addresses that never answer and keep the dial queue full. A list is now read only as the answer to this node's own request, once per request; others are ignored.
- **A dial that fails part way gives its outbound place back.** When writing the handshake to a dialled peer failed, the peer stayed in the peer list, its outbound place stayed taken (eviction frees only inbound places) and the connection stayed open, until a restart. Every failure while setting up the gossip stream now undoes the same records and closes the connection. A banned address is no longer dialled, and up to four peer-exchange dials run at once, so an address that never answers no longer holds up the others for about 90 seconds each.
- **A connection that closes before its gossip stream leaves no peer behind.** A peer's state was cleared when its gossip stream ended, so a peer that authenticated and closed without opening one stayed in the peer list, held an inbound place and stayed in the counts until a restart. Its state is now cleared when the connection ends. `peers.json` also no longer lists peers that dialled this node, which the entry on saved peers below already promised, and the map of peer node IDs no longer keeps addresses of peers that left.
- **A node no longer stores peer blocks it can never use.** A block whose parents are all more than 1,000 numbers below the node's applied tip (`STALE_BRANCH_DEPTH`) can neither become part of the chain it follows nor be merged into it, because both are bounded at 200 (`MAX_REORG_UNDO`, `MERGE_DEPTH`). Such blocks were still stored and passed on; now they are refused before the rest of the checks, without penalty, as a deep reorg is. The peer handlers' tip height also no longer moves down when an older block arrives.
- **gRPC v2 blocks and receipts report what the chain holds.** `GetGasPrice` returned a fixed 20 gwei; it now gives the same price as `eth_gasPrice`, the latest base fee plus 0.1 gwei. A block's `state_root` was empty and is now the header's, its `gas_limit` is the chain's block gas limit, and its `gas_used` adds up the stored receipts instead of the transactions' gas limits. A receipt's `cumulative_gas_used` counts the transactions before it in the block, and its `logs` are the stored ones (they were always empty). A block applied before receipts were stored counts 21,000 for a transfer and the gas limit otherwise, as JSON-RPC does.
- **Old blocks also leave transaction data on disk only.** A slim copy of an old block (`SLIM_DEPTH`) dropped signatures and public keys but kept each transaction's `data`, up to 128 KB a transaction, in memory for as long as the node ran. It now drops `data` too, and the early-slimming limit (`FULL_BLOCK_SLIM_BYTES`, 128 MiB) counts data bytes as well as signature bytes. Readers still return blocks and transactions in full from the block store. Testnet transfers carry no data, so memory there barely changes; the change bounds what data-heavy blocks can hold. Node-local, no consensus change. From the four-stage audit (STOR-MED-02).
- **RPC: a taken port or unreadable TLS files stop the node.** When the JSON-RPC port was in use, the node moved to one of the next ten ports and only logged it, so wallets, the explorer and scripts using the configured port reached whatever held it, often an older node. When the TLS files could not be read, the node ran with no RPC server at all. `Node::start` now opens the port and loads the TLS files before anything is served, and returns an error, also written to `node.err`, if either fails. Node-local, no consensus change.
- **Mempool: cheap checks before the signature.** The pool checked a transaction's post-quantum signature first, then its fee, whether it was already held, its sender's balance and its nonce. A peer could relay transactions from fresh unfunded keys, or with nonces already used, and each one cost a signature check while the refusal cost the peer nothing. The fee, duplicate, balance and old-nonce checks now come first. A transaction they let through is checked in full as before. Node-local, no consensus change.
- **Mempool: a transaction that no block takes expires.** A mining stream that drew a transaction and put it back reset its submission time, so one that could not pay the base fee stayed in the pool for good. It now keeps its time. Drawn transactions are no longer lost when a template has no usable parents, or when the other stream draws one as it goes back, and putting them back no longer holds the chain's write lock.
- **Mempool: one ready transaction per sender and nonce.** Several with the same nonce could wait for a block, and only one could apply. A second now replaces the first if its fee is more than 10% higher, and is refused otherwise. The marks on transactions being mined are no longer cleared when there are more than 10,000, which one full Stream A block can hold.
- **Restarts: burned fees, snapshots and wrong state roots.** The burned-fee total is read from the stored blocks instead of starting at 0, `irondag_createSnapshot` lists every account and not only those used since the start, and a node starts however many stored branches declare a wrong state root (it gave up after 8).
- **`eth_call` sees accounts that are only in the database.** After a restart, a contract asking about an account with a balance or nonce but no code (`EXTCODEHASH`) could be told it did not exist. Blocks were not affected.
- **Transaction ordering policies use the current time.** Ages were measured at the node's start, so the hybrid and time-weighted policies saw every new transaction as 0 seconds old. Fee concentration in the fairness metrics no longer takes quadratic time or overflows, and the unused fairness pass over each mined block is gone.
- **Explorer: a failed request is shown as one.** When the node did not answer, an address showed a balance of 0 IDAG, a transaction or block "not found", and the Blocks page "Loading…" for good. Each now says it could not load and offers a retry. A value the page cannot read shows a message instead of a blank page, and block difficulty is exact above 2^53. The faucet page, whose method the public node refuses, and the MetaMask instructions, which could not work, are gone. The container's nginx sends the same security headers as the public site, except HSTS.
- **Desktop wallet: keys can be saved and used, and the app starts a node.** No screen saved, unlocked or backed up a key, so the wallet could not send; the Send tab and Settings now share one key screen for that. The app started `irondagd` with ports as bare numbers, which the node ignores, and an absolute data folder, which it refuses: each value now follows its flag, peers are checked as `IP:PORT` or `NODE_ID@IP:PORT`, and the node gets a random API key that the wallet then uses.
- **Desktop wallet: amounts are exact.** Value and fee go to the backend as text and are parsed there with up to 18 decimals; floating point could change the last digits. The confirmation shows the fee, and balances and history show every digit.
- **Desktop wallet: keystore format 3.** Argon2id uses 64 MiB and 3 passes (was 19 MiB and 2), the scheme and version are authenticated, passwords need 12 characters, and files are replaced in one step. Format 2 still opens, and a password change rewrites it. Builds from before this change do not open format 3.
- **Desktop wallet: contacts and accounts are not overwritten while the keystore is locked,** and not written as plain text while there is a keystore. Their key is stored in the keystore, so a password change replaces one file.
- **Desktop wallet: node connection.** Plain `http://` is accepted only for this machine, an API key set in Settings is kept in memory and dropped when the endpoint changes, redirects are not followed, and a node on a chain other than 11569 is refused.
- **Desktop wallet: a send the node does not answer is reported as such,** with the transaction hash. It was shown as a failed connection, and sending again could pay twice.
- **Desktop wallet: nodes started from the app stop when its window closes.** The clean-up at startup, which looked for the wrong process name, is removed.
- **Peers: saved addresses and outbound connections.** A node saves only the peers it dialled itself, loads at most 64 of them, and no longer waits for them to answer before it finishes starting. A full node makes room by dropping inbound peers only. Two peers with nearly the same peer list are logged but keep their scores, since in a small network that is normal.
- **Peers: message reading.** A message that arrives in pieces with pauses between them is read whole. A peer that announces a message over 10 MiB, or stops part way through one for 30 seconds, is disconnected. At most 10 blocks and 20 peer addresses are taken from one message, the most a node sends.
- **Sync skips blocks the node already has** before checking them, and repeats within a page.
- **Parallel Stream A mining returns the nonce and hash of the same solution** when two threads find one at once.
- **Config file: a pruning interval, batch size or RPC limit of 0 is refused at start,** as on the command line.
- **gRPC v2 receipts use the stored result:** status, gas used and contract address. The address of a new contract was computed wrongly.
- **P2P certificates are valid for ten years, from a day before they are made.** A node running longer than a year, or a peer with a slow clock, could fail the handshake. STUN replies must match the request.

### Removed
- **Tokenomics documents, apart from the supply amount.** `TOKENOMICS.md`, the whitepaper's section 15 and the `V1_SPECIFICATION.md` allocation and emission lists described launch plans, allocations, vesting and emission that did not agree with each other or with the node. `TOKENOMICS.md` and `docs/BRAIDCORE_MINING_ANALYSIS.md` (a comparison of the node with those plans) are deleted, and the README and whitepaper now state only the planned cap of 10,000,000,000 IDAG, which the node does not enforce yet (SPEC section 16). The whitepaper's token status claims went too. Block rewards, halving and the fee burn the node applies are still in SPEC.md.
- **Desktop wallet: time-locked transactions and the test runner.** The node only returned an unsigned time-locked transaction that nothing could send, and the test runner called scripts that do not exist.
- **Leftovers from the initial commit.** The Foundry test setup (`contracts/`, `test/`, the `lib/forge-std` submodule, `foundry.toml`, `foundry.lock`, `.gitmodules`, `docs/INSTALL_FORGE.md`) and `release/README.txt` had not changed since June. Nothing built or tested them, and the release README described a Windows ZIP and `start_node.bat` that do not exist. The test ERC-20 there was named "IronDAG Token" with symbol IDAG, which reads like the native coin. `docs/SMART_CONTRACT_TUTORIAL.md` still covers writing and deploying Solidity contracts.

### Added
- **`--rpc-tx-submit-limit` sets how many raw transactions one IP may submit a minute.** It was fixed at 100 a minute with a burst of 20, so a wallet backend or a load test sending through one node could not pass about 1.7 transactions a second. The default stays 100; a higher limit gets a burst of one second's worth. Also `rpc_tx_submit_limit` in the config file. Submissions still count toward `--rpc-rate-limit`.
- **`load_test` works on era 4.** It signed secp256k1 transactions, which era-4 nodes refuse, from accounts it never funded. It now derives fresh ML-DSA senders from a funder seed for each run, funds them along a doubling tree (2,048 senders in 11 rounds), sends transfers through `irondag_sendRawTransaction` at a ramp of set rates, and reports per phase what was offered, accepted, refused and mined, the peak mined rate over 30 s, and the time from send to mined. The RPC accepts only a sender's next nonce, so each sender has one transaction in flight; mined transactions are counted from batched nonce reads, which see every block of the DAG.
- **`tx_scenario` shows what transactions do to a chain.** It signs a scripted mix with the node's own ML-DSA code (transfers between ML-DSA-65 and ML-DSA-87 accounts, a contract deploy and two calls, a transfer to the zero address), sends each with `irondag_sendRawTransaction`, follows it to its receipt and writes a report of gas, fee charged, fees burned, balance changes and contract storage. It then sends eight transactions the node must refuse (zero fee, wrong chain ID, nonce gaps, replay, overspend, tampered or missing signature, another key's signature) and checks that none changed a balance or nonce.
- **Consensus specification (roadmap 4.2).** `SPEC.md` lists every era-4 consensus rule (83 rules: versioning, encodings, header, proof of work, difficulty, timestamps, DAG and colouring, limits, fees, rewards, transactions, signatures, genesis, EVM, P2P), each with an ID, the code that enforces it and its tests. `tests/consensus_vectors.rs` fails if a rule names a test that does not exist or the spec's era, chain ID or genesis hash drift from the code. Known-answer vectors for the Merkle root, PoW preimage, Stream A and B hashes, signing and header hashes, witness hash, transactions commitment, addresses and genesis commitment are in `tests/vectors/consensus/era4.json`, cross-checked by an independent Keccak implementation; a unit test rebuilds the published era-4 genesis hash. New tests cover the rules that had none: zero-fee refusal, a repeated parent, value sent to a contract without data, and value sent to the zero address. The spec's open items: no height-activation mechanism yet, `MAX_SUPPLY` not enforced, halvings about twice as often as the interval's comment assumes, and mixed length-prefix byte orders. `V1_SPECIFICATION.md` is marked out of date for consensus.
- **Adversarial testnet program and no-reset policy (roadmap 4.3).** `docs/testnet/POLICY.md` commits the public testnet to no planned resets from the era-4 genesis (2026-12-12 06:05 UTC): later consensus changes ship as height-activated forks, and every reset, 30-minute stall or confirmed attack gets a public post-mortem in `docs/testnet/incidents/`. `docs/testnet/ADVERSARIAL.md` invites outside nodes and attacks (orphan floods, bad Stream B blocks, reorg attempts, peer and transaction floods) for public credit, with rules and a reporting path; `PARTICIPANTS.md` lists who joins. 4.3 is done after 90 days without a reset and 3 outside participants. New counters back it: refused peer blocks by reason, orphans stored and evicted, orphan pool size, reorgs with blocks undone and the deepest one, and blue and red blocks, on `/metrics` (`irondag_blocks_refused_total{reason}` and others) and through a new public read-only RPC method, `irondag_getNetworkHealth`, which carries no peer addresses. A Grafana dashboard (`irondag-adversarial.json`) and an explorer page at `/status` show them.
- **GPU measurement of Stream B (roadmap 3.5).** `tools/argon2d-gpu-bench` runs the Stream B Argon2d (64 MiB, one pass, one lane) on any OpenCL GPU and checks its hashes against the `argon2` crate the node uses. On an RTX 3060 it reached 1,520 H/s at 155 W, about 9.8 H/J, 2.6 times a server CPU core per joule. Against Blake3 on the same card that gives a Stream B weight of about 1.2 million, or about 720,000 if a miner reached the card's memory bandwidth limit. Both are within 2 times of the chosen 1,000,000, so `STREAM_B_WORK_WEIGHT` stays. Figures and method in `docs/STREAM_B_ARGON2D.md`. The tool is a separate crate, outside the node's build.
- **RPC surface tests and a coverage floor (roadmap 3.3, first part).** `tests/rpc_surface.rs` reads every method from the dispatch table in `src/rpc.rs`. It checks that, with an API key set, only the 15 public read methods answer without it, and it sends 18 kinds of malformed params to every method, failing on any panic, hang or broken response envelope. A new workflow measures line coverage of the RPC and gRPC servers and fails when a file drops below its floor.
- **Reproducible builds and signed releases (roadmap 4.1).** `rust-toolchain.toml` pins Rust 1.100.1, and every workflow uses it. The Dockerfile's builder pins its Rust image by digest and takes Debian packages from a fixed snapshot, and a new `binary` stage exports just `irondagd`. A new workflow builds that binary twice with no cache, on Ubuntu 24.04 and 22.04, and fails unless they are bit-identical. Releases now publish the Linux binary from that build, a `SHA256SUMS` file and a Sigstore-signed build provenance attestation for every file. How to rebuild and check is in `REPRODUCIBLE_BUILDS.md`.
- **Peer pinning (D5-4).** Peers can be given as `NODE_ID@IP:PORT` in `--peer`, `--bootstrap-peer` and the config lists; the node logs its own ID at startup. A dialled peer that proves another node ID is dropped before the handshake (close code 5) and the mismatch is logged with both IDs. Saved peers keep the ID they proved and are pinned to it after a restart; a config pin wins over a saved one. Plain `IP:PORT` still works, and old `peers.json` files and sled peer records load unpinned.
- **EVM state tests in CI (roadmap item 7).** A new workflow runs Ethereum's GeneralStateTests (Shanghai results, `ethereum/legacytests` at `1f581b8`, cached) through the block execution path on pull requests that touch the EVM or block execution, and weekly. It fails on any case outside the known list of 259 (`tests/vectors/eth-state-tests/shanghai-failures.list`), each explained in `docs/EVM_STATE_TESTS.md`.
- **Chain stall alarm.** A node now logs `Chain stalled: no new block for N minutes` at ERROR when no block has been added for 10 minutes, repeats it every 5 minutes, and logs when blocks come again. `GET /health` answers 503 with `"status":"stalled"` and the idle time while that lasts. It reads the lock-free block number, so a stuck chain lock cannot silence it. On 2026-12-09 both testnet nodes stopped adding blocks for 21 hours and nothing said so. `deploy/public-testnet/stall-ping.sh` is a cron dead-man check for the node hosts: it pings a Healthchecks.io check while the newest block is under 10 minutes old and reports a failure otherwise, so a stalled chain, a dead node or a dead host all raise an alert.
- **NIST ACVP vectors for ML-DSA-65 and SLH-DSA-SHA2-192s (roadmap 3.4).** New tests in `src/pqc/nist_acvp.rs` check key generation, signing and verification against NIST's ACVP test cases for the two parameter sets consensus uses: 70 ML-DSA-65 and 52 SLH-DSA cases, covering the context-string interface the node uses, the FIPS "internal" functions and, for ML-DSA, external mu. ML-DSA key generation goes through `PqAccount::from_ml_dsa_seed`, the node's own path. SLH-DSA signing is slow in debug builds, so each pull request signs 4 of the 28 SLH-DSA cases and the nightly job signs all of them; `slh-dsa` and `sha2` now build optimised in dev and test profiles. The vectors are trimmed from usnistgov/ACVP-Server to about 1.5 MB; see `tests/vectors/nist-acvp/README.md`. SQIsign already had its own KAT test. ML-KEM-768 lives inside `aws-lc-rs` (TLS) and is not covered here.
- **Fuzz targets (roadmap 3.1).** `irondag-blockchain/fuzz` has cargo-fuzz targets for P2P message decoding, peer blocks (`precheck_block`), transactions, GHOSTDAG k-cluster colouring and ML-DSA, SLH-DSA and SQIsign signature checks, plus a seed corpus generator. CI fuzzes each target for 5 minutes nightly. See `docs/FUZZING.md`.
- **Ethereum state tests runner (roadmap 2.3).** `cargo run --example eth_state_tests -- <GeneralStateTests dir>` runs Ethereum's GeneralStateTests (Shanghai cases) through the block execution path and checks the state root and logs. 17,909 of 18,274 runnable cases pass (98.0%). It found three differences from Shanghai: pairing precompile gas, SELFDESTRUCT keeping code and storage, and modexp with no base or modulus. They change consensus and are fixed separately. See `docs/EVM_STATE_TESTS.md`.
- **README states how the code is written (roadmap 4.7).** A "How this code is written" section says most code and docs are written with Claude Code under the maintainer's direction (192 of 202 non-merge commits on `main` carry a Claude co-author trailer), that one maintainer merges every pull request, and that the node has had no outside audit.
- **Consensus hard fork (Fork 3): SQIsign level III accounts, opt-in.** New `PqAccountType::SqiSign3` (SQIsign round 3, isogeny based): 129-byte public keys and 306-byte signatures, 435 bytes per transaction instead of about 5 KB for ML-DSA-65. Not a NIST standard and not audited; ML-DSA-65 stays the default and block headers and peer authentication stay ML-DSA-65. The desktop wallet can create SQIsign accounts ("Create Compact Wallet (Experimental)"); their keystore and backup hold the 417-byte secret key.

### Changed
- **A recent transaction's signature is in memory once, and at most 128 MiB of them are.** A heap count on a local chain of 3,000 ML-DSA-87 transfers showed 28,484 bytes held per recent transfer: 7,860 for the chain's full block, the same again for a second full copy in GhostDAG's block cache, and the rest mostly sled's page cache. With a database, GhostDAG no longer keeps block bodies in memory; the node never read them from there. The chain now drops a block's signature and public key bytes before it is 1,000 numbers down once the full blocks hold more than 128 MiB of them (`FULL_BLOCK_SIGNATURE_BYTES`), since at 60 transfers a second that window alone would have passed 2 GB. With near-empty blocks the window is unchanged. Such a block is read from disk when asked for. 20,623 bytes per recent transfer after the change; sled's share is not changed here. No consensus, wire or storage format change.
- **The node keeps the signatures of old blocks on disk only.** A block 1,000 or more block numbers below the highest the node holds (`SLIM_DEPTH`) stays in memory without the signature and public key bytes of its header and of its transactions; everything else, the indexes included, stays as it was. A heap profile of a node starting on a 39,400-block chain showed 599 MB of a 1.35 GB peak was blocks decoded into memory, nearly all of it those bytes: about 7.2 KB of signature and public key per header and per transaction, against a few hundred bytes for the rest of a block. The node held every block in full for as long as it ran, so memory grew with the chain. Whatever returns a block or a transaction (RPC, sync and block requests from peers, reorgs) reads an old one in full from the block store, and reports it missing if the store cannot give it; the block store refuses a block without its signature bytes, so a full block is never overwritten. Startup decodes each stored block into this form at once and reads the newest 1,000 numbers again in full, and GhostDAG keeps only the header fields it needs from its own scan, so the full chain is never in memory together. The gRPC v2 `GetTransactionByHash` and `GetTransactionReceipt` use the transaction index, not a scan of every block; they now find a transaction only in the block where it applied. Measured on a copy of the testnet chain (about 40,000 blocks, two malloc arenas), three minutes after start: the heap fell from 1,276 MB to 668 MB and resident memory from 1.74 GB to 1.02 GB, and loading the chain took 7 s instead of 40 s. A chain without a database keeps every block in full. No change to consensus, the peer protocol or the data on disk.
- **Docs match era 4 and the load tests.** New [docs/testnet/LOAD_TEST.md](docs/testnet/LOAD_TEST.md) records the three testnet load tests of 13 December 2026, with method, limits and the ceiling math; the whitepaper's throughput section, the README and the TESTNET_SETUP checklist point to it instead of saying nothing was measured. The whitepaper no longer describes Verkle trees, sharding, privacy or their RPC methods as present (removed in era 4), counts 69 RPC methods, marks retired capability bits, fixes the config example and build commands, and drops the "development paused" website note. V1_SPECIFICATION.md's 1,000+ and 5,000+ TPS targets are marked as unmeasured early targets. The README Rust badge shows the pinned 1.100.1. `cargo audit` no longer ignores RUSTSEC-2025-0055: it came in through ark-relations, which era 4 removed.
- **Desktop wallet: screens for node features that are gone are removed (roadmap 3.7).** The Account Abstraction, Privacy, Oracles, Recurring and Stop-Loss tabs, the gasless option on the Send tab, the reputation card on the Wallet tab and the shard and parallel-EVM figures on the Metrics tab called 34 RPC methods the node does not serve (or answers with `-32601`), so each failed or showed nothing. They and their Tauri commands are removed. A saved tab that no longer exists opens the dashboard.
- **Verkle removed (roadmap 3.7).** No node build switched Verkle state mode on: nothing set `enable_verkle`. Its proofs were 32-byte placeholders that checked nothing once the pairing code went with the `privacy` feature. `src/verkle`, the Verkle constructors and branches in `Blockchain`, the `enable_verkle` node setting and `irondag_getStateRoot`, `irondag_getStateProof` and `irondag_verifyStateProof` (now `-32601`) are removed. No consensus, storage or wire change: block execution never read Verkle state.
- **Consensus and wire change (era 4): privacy, the privacy pool, gas sponsorship and sharding removed (roadmap 3.7).** None was switched on in a node build, but each reached consensus code or the P2P protocol. The transaction's `sponsor` field is gone: flag bit 4 of the v2 hash input is no longer used, and the "every optional field" hash vector changed. The block overlay, undo record and state digest no longer carry sponsor spends or pool deposits (both lists were always empty, so no digest changes). `Block.zk_proof` is gone, which changes the stored and wire encoding of a block. The `NewShardBlock`, `RequestShardBlocks` and `ShardBlocks` messages are gone, which renumbers the P2P messages after them; `CAP_SHARDING` is retired. The `privacy` cargo feature, the arkworks dependencies, `src/privacy`, `src/zk`, `src/privacy_pool.rs`, `src/gas_sponsorship.rs`, `src/sharding`, the `zk_setup` binary, the `--privacy-proving-key`, `--privacy-verifying-key` and `--zk-keys-dir` flags, the shard metrics and Grafana dashboard, and 20 RPC methods (now `-32601`) are removed. Verkle stays, with placeholder proofs only (the pairing-based KZG code went with the `privacy` feature). Rides the era-4 restart.
- **Consensus change (era 4): GHOSTDAG k is 24.** The 24-hour 3-node run on the era-3 testnet (three honest nodes, one of them a desktop node capped at half a core) measured a steady-state maximum of 12 for the k a merged block needs, up from 8 on two nodes, with p99 6 and the deepest check 49. k stays twice that maximum, so `KCLUSTER_K` goes from 16 to 24; the depth bound stays 200. The reading is in `docs/fork2-shadow/2026-12-11-testnet14.md` and the decision in `docs/D3C_FORK_CHOICE_REVIEW.md` section 6. Two tests now derive their block counts from k.
- **Removed modules the node never started (roadmap 3.7).** Account abstraction (wallets, social recovery, batches), oracles, stop-loss, recurring transactions, governance, reputation, the light client, parallel EVM and the unused `node::pool` are gone: about 11,900 lines, with their 45 RPC methods and `irondag_getStateRootHistory`, which read only the light client. None of them was constructed by the node, so their methods only ever answered "not available"; they now return -32601. The README no longer lists account abstraction as shipped. No consensus, storage or wire format change.
- **SQIsign is testnet only.** A mainnet launches without the `SqiSign3` account type, and refuses it, until SQIsign is a NIST standard and signing is constant time. Recorded in the README, the threat model (T8 and the before-mainnet checks), the account type's docs and the wallet's tooltip. No code path changes; testnet keeps accepting it.
- **Network era 4: Fork 4, EIP-6780 SELFDESTRUCT (H-1) and the header state digest (H-2) ship together (M-1).** Fork 4 changed EVM results with no era or activation point, so a node built from `main` would have joined the era-3 testnet and split from it on the first pairing call, SELFDESTRUCT or modexp edge case, silently until H-2. `NETWORK_ERA` is now 4, `DEFAULT_CHAIN_ID` 11569 (era 3 was 11568), and peers must send the new `CAP_NETWORK_ERA_4` bit, so era-3 nodes are refused at the handshake and era-3 transactions never verify. The genesis hash changes with the era. The era table test has era 4's row. Deploy and local configs, the explorer, the desktop wallet default and the docs move to 11569; the testnet runs era 3 until its genesis restart (steps in `docs/D3C_FORK2_BUILD.md`).
- **Docs say what shipped (L-3).** The post-quantum threat model marks D3c (the k-cluster blue set) done in Fork 3, with k = 16 provisional. The wiki says the Verkle light client works only with Verkle on, which the testnet doesn't use. Old CHANGELOG headings no longer reuse roadmap numbers ("Phase 2.1/2.2/2.4" became dated labels). A server host name in the April testnet entry is now "node A/B". Roadmap item I-7, the stale Merkle comment in `pow.rs`, was already fixed in #110.
- **Consensus change (era 4): block headers commit a state digest (H-2).** Nothing compared state between nodes, so two nodes could accept the same blocks and hold different balances or storage without an error (a version skew, as with Fork 4, or a nondeterminism). After each block, a node now chains a state digest: Keccak-256 of `IronDAG-state-v1`, the digest before the block, and what the block changed (every balance, nonce, code hash and storage slot whose value changed, the receipts, the fees burned, the privacy pool deposits and the sponsor spends). The first block, genesis, chains from its header's commitment to the allocations. A block's `state_root` (already in the proof-of-work hash) must be its selected parent's digest, so each block on the selected chain commits the state its parent left, and a node whose state differs refuses the next block with `UnexpectedStateRoot`. The check runs as the block arrives when its selected parent is on the applied chain, before it is stored; otherwise when state reaches it, and a block that fails then is disqualified with every block built on it, so fork choice never picks them. The miner reads the value from `Blockchain::expected_state_root`. The digest is kept in each block's undo record, so storage format 3: data directories of format 2 are refused. It is not a Merkle root: it shows that two states differ but cannot prove one account. Rides the era-4 restart with Fork 4.
- **Public claims match the code (roadmap 0.1 follow-ups).** The whitepaper no longer claims 160,000+ TPS from sharding, invented DAG stats, Byzantine fault tolerance, MetaMask support, "129+ IronDAG-specific" RPC methods or a "complete" RPC list with nine methods that do not exist. It now says throughput is unmeasured, gives a ceiling of about 240 ML-DSA-65 transfers a second from the block limits, marks sharding and Verkle trees as off by default, and has a real file tree. The staking guide described validator staking that does not exist; it now says IronDAG has none and what oracle registration really is. The wallet guide, V1 spec (k-cluster parameters, finality), SECURITY.md (no hash-algorithm scheduler) and the technical proof sheet (129 RPC methods) are corrected too. The stale `IronDAG_WHITEPAPER.html` copy (B3MemHash, Ed25519 peer identity, "MetaMask live") is removed; the Markdown is the one source.
- **Per-IP peer limits group IPv6 by /64 (D-3).** Bans, offense counts, the Stream B verify budget, the signature budget and the orphan pool's per-peer cap were kept per full IP address. An IPv6 host usually holds a whole /64 and could send from a fresh address each time, escaping bans and getting new budgets. They are now kept per /64 for IPv6 (`network::peer_ip_key`); IPv4 is unchanged and IPv4-mapped IPv6 counts as its IPv4 address. The listener is IPv4-only today, so nothing changes on the testnet. Node-local, no consensus change.
- **The GhostDAG cache prune no longer calls itself red-block pruning (R-7).** `prune_red_blocks` and `prune_old_blocks` are now `evict_old_hot_blocks` and `evict_old_cached_blocks`. They only ever evicted hot-cache entries more than 100 heights old, blue or red (the blue set they checked was never filled), and blocks stay in `CanonicalDag` and on disk. The old names clashed with Fork 3, where red has a consensus meaning. No behaviour change.
- **Consensus change (Fork 4): three EVM rules now match Ethereum.** Found by the Ethereum state tests (roadmap 2.3). (1) The BN254 pairing precompile (0x08) charges 45,000 plus 34,000 per pair (EIP-1108); it had the two numbers swapped. (2) SELFDESTRUCT follows EIP-6780 (Cancun): it sends the whole balance to the target and deletes the account, code and storage included, only if the account was created in the same transaction. Otherwise code, storage and nonce stay, and a contract that names itself as the target keeps its balance. It used to zero only the balance and nonce. Shanghai's rule, which deletes every self-destructed contract, was on `main` briefly and dropped before any deploy: it rewrote every slot of the contract for a fixed gas cost, so a contract with many slots could stall every node, again on each CREATE2 re-creation (H-1). EIP-7610 (no CREATE onto an account with storage) holds by construction, since such an account always has a nonzero nonce. Undoing the block restores a deleted account. (3) modexp (0x05) with no base and no modulus costs the 200 minimum whatever the exponent length; it was out of gas for an exponent length over 2^32. Nodes on different versions disagree on any block that uses one of these, so it ships in era 4 (below), not as an upgrade of the running era.
- **A storage slot written to zero is removed.** Committing a block, or an EVM run outside a block, used to store the zero, so a cleared contract kept every key on disk. Undo records are unchanged and still restore the old value. Reads already treated a missing slot as zero, so no EVM result changes.
- **The Stream B hash pool size can be set (N-8).** The pool holds one 64 MiB Argon2d buffer per worker for the life of the process, one worker per CPU up to 16 (1 GiB). New flag `--stream-b-workers N` (1 to 16) caps it for nodes that need less memory; values outside that range are refused at startup. The startup log line now says the memory is held for the node's life and names the flag, and `docs/STREAM_B_ARGON2D.md` says the same.
- **BLOCKHASH finds the block by binary search.** `BlockEnv::block_hash` scanned the up-to-256-entry window for each call; it now binary-searches the newest-first list, with the same answers. 1.5 million calls (about a block's gas at 20 gas each) take 18 ms instead of 85 ms on a release build. New `consensus_bench` measures that and `KCluster::classify` on a merge set of 100 reaching 200 heights back (1.8 ms).
- **Consensus hard fork (Fork 3): GHOSTDAG k-cluster colouring, red blocks mint nothing.** Each block's merge set is classified with GHOSTDAG's two-condition k-cluster check (k = 16, `KCLUSTER_K`), taken by score then hash. A block is red if more than k blues are in its anticone, if a blue there already has k, or if its check would read more than 200 heights below the selected parent (`KCLUSTER_DEPTH`, red by depth, which bounds the cost per block). A red block keeps its place in the execution order and its transactions apply, but it earns no reward, its coinbase share of fees is burned and its work does not count: the header's `cumulative_work` is now blue work. The merge-set execution order is by score then hash instead of work then hash. Its colour is fixed by the chain block that merges it, and a reorg that recolours a block reapplies it with the new colour. Blue and red counts cover the best tip's past. k comes from two testnet readings (steady-state maximum 8); the 24-hour 3-node run is still open. Rides the era-3 genesis restart, which already refuses era-2 blocks, data and peers, so no extra version field is added.
- **Consensus hard fork (Fork 3): blocks commit to transaction witnesses.** The proof-of-work hash now covers `Keccak256("IronDAG-block-txs-v1" || transactions root || witness root)` (`pow::transactions_commitment`), where the witness root is the Merkle root of each transaction's `witness_hash` (signatures, public keys, multisig and privacy data). Transaction hashes are unchanged. SQIsign signatures are malleable; with this, a rewritten signature invalidates the block instead of making a second valid copy of it.
- **Consensus hard fork (Fork 3): signature verification is paid for in gas.** The 21,000 base covers one ML-DSA-65 check; SLH-DSA-SHA2-192s pays 54,000 more and SQIsign level III 790,000 more, on the native and the EVM path. `gas_limit` must cover the surcharge. Gossiped transactions with a surcharge spend a per-IP verification budget before they are checked. The desktop wallet declares 75,000 gas for SLH-DSA transfers.
- **Storage and wire format (era 3): `Hash` and `Address` are raw bytes in bincode.** They were written as `0x` hex strings even in bincode, 74 bytes for a hash and 50 for an address. Binary formats now get the raw 32 or 20 bytes; JSON, TOML and other human-readable formats keep `0x` hex, so the RPC, genesis files and keystores are unchanged. Blocks, transactions and P2P messages get smaller on disk and on the wire, so a block with the same transactions has a smaller serialized size against `MAX_BLOCK_SIZE`. Block, transaction and signing hashes do not change: they are built field by field, not from bincode. Older data directories and peers are already refused by era 3.
- **Consensus hard fork (Fork 2): Stream B proof of work is Argon2d.** Stream B blocks hash with Argon2d (RFC 9106, version 0x13, 64 MiB, one pass, one lane, salt `IronDAG Stream B PoW v1`) over the same PoW preimage, in place of B3MemHash, which was not memory-hard (D7). The hash runs on the fixed Stream B pool, so a node holds at most 1 GiB of Stream B buffers. Peers must advertise the new capability `CAP_ARGON2D_POW` (bit 7); bit 1 (`CAP_B3MEMHASH`) is retired. `STREAM_B_WORK_WEIGHT` rises from 31,000 to 1,000,000: one Argon2d hash costs about 110,000 Blake3 hashes on the nodes' CPUs, but about 0.8 to 5 million on the GPUs an attacker would use on both streams, so the weight follows attacker cost (N-3). The CPU miner hashes 50 nonces per Stream B batch instead of 400, to stay inside the timestamp window. Every Stream B block hash changes, so this rides the Fork 2 genesis restart. See `docs/STREAM_B_ARGON2D.md`.
- **Consensus hard fork (Fork 1, step 1): fork choice counts a block's whole past, and Stream B work is weighted.** A block's own work is its difficulty times its stream's weight: 1 for Stream A and 31,000 for Stream B (`STREAM_B_WORK_WEIGHT`, the measured CPU cost of one B3MemHash hash in Blake3 hashes). A block's work is its selected parent's work, plus the own work of every block it merges, plus its own. A block mined on stale tips no longer beats newer blocks it never saw, and Stream B blocks count toward fork choice. `CanonicalDag` and `GhostDAG` share one implementation (`consensus::order::cumulative_work`). Nodes on the old rule choose different tips, so the testnet restarts from genesis. Not in this step: work committed in the block header, and the k-cluster blue set (Fork 2). See `docs/D3C_FORK_CHOICE_REVIEW.md`, section 6.
- **Consensus hard fork (Fork 1, step 2): the block header commits the block's cumulative work.** New header field `cumulative_work` (u128), covered by the proof-of-work hash and the miner's signature. The miner sets it from the parents it chose. Every node computes the same value from the block's past and refuses a block that declares another (`BlockchainError::UnexpectedCumulativeWork`), on the local, gossip and sync paths, before the block is stored or executed. Every block hash changes, genesis included, and blocks stored before the fork do not load, so nodes start from an empty data directory. Block JSON from the RPC has a new `cumulativeWork` field (hex string). Code that builds a block by hand must set the field from `Blockchain::expected_cumulative_work`; `BlockHeader::new` fills in the block's own work, which is right only for genesis.

### Fixed
- **RPC limits.** A TLS handshake has 10 seconds and a client has 60 seconds to take its reply. Request headers end at the first blank line, not at one inside the body. `irondag_getTps` looks back at most an hour, `irondag_getMevMetrics` at most 100 blocks, `irondag_traceFunds` takes at most 10 hops and 100 paths, and `eth_call` and `eth_estimateGas` run with at most a block's gas. An address leaves the rate limiter once its budget has refilled. Parse errors are always valid JSON.
- **`--rpc-trusted-proxy <IP>` counts each visitor behind a reverse proxy.** All of them shared the proxy's budget. Also `rpc_trusted_proxy` in the config file. Off by default.
- **Mining pauses for a sync only once it has added blocks.** It paused when a peer reported more work. Now it pauses for two minutes each time a sync has added 24 blocks that each made the node's own chain heavier, and a sync that adds nothing for two minutes ends. A block in a sync page whose hash misses its difficulty is penalised like any other invalid block.
- **A banned, evicted or refused peer is disconnected**, not only removed from the peer list. Sync requests count toward the message limit and have four minutes to finish.
- **Inbound connections are limited per address.** At most 8 connections from one address may be authenticating at once, after a QUIC Retry confirms the address. A peer's first message must be its handshake, and a dialled peer that does not run this era's rules is disconnected.
- **Two locks on the peer lists are always taken in the same order**, so they cannot wait for each other.
- **Metrics have the names the dashboards use, and real values.** 33 metrics were exported as `irondag_irondag_...`, so four of the five Grafana dashboards showed nothing. They are now `irondag_...`; a scraper that used the doubled names must drop one prefix. Mined blocks, their sizes and rewards were never recorded, since the miner was not given the metrics. Blocks and messages from peers, transactions in the chain and transactions per second stayed at 0, and the transaction pool metric held the number of transactions in the chain. Height, transactions, fees and DAG colours keep their last value when a scrape meets a block being added, instead of 0, and a peer that has gone no longer keeps a latency. Five metrics that nothing filled in are removed: `mining_duration_ms`, `block_validation_duration_ms`, `total_fees_collected`, `rpc_request_duration_seconds` and `rpc_active_requests`. The Grafana compose file mounts its dashboards from the right folder.
- **Replies to peers and the gossip handshake have size limits.** A node built its reply to a request for blocks by hash with no limit on the hashes or on the size of the blocks, read up to 500 full blocks for a sync page before cutting it to the 5 MiB a reply may take, and did not limit a reply with missing transactions. It also took a gossip handshake of any length. Now a request by hash names at most 10 blocks (the most parents a block has) and one for more is ignored, reading for a reply stops at the size one message can carry, and a handshake over 4 KiB is refused. A peer that gets part of what it asked for fetches the rest through sync.
- **A block no longer repeats transactions from the blocks it merges.** When another block won a race, the losing block's transactions went back to the pool and were mined again, often in the very block that merged the losing one. The merged copy runs first, so the second was skipped and only took space. In the eighth testnet load test 8,153 of 80,913 transaction slots were repeats, and 7,469 of those were in a block merged by the one that repeated them. A miner now leaves these transactions in the pool; they are dropped once the merging block is applied.
- **A node no longer asks for, or sends, the missing transactions of a compact block.** A node that could not rebuild a compact block always asked for the full block too, so the exchange was not needed. Both messages are now ignored; they stay in the wire format because older nodes send them. Rebuilding a compact block copies only the transactions it names, not the whole mempool, and a block counts as seen only once it is rebuilt.
- **A node that cannot open its data directory stops.** It logged a warning and ran on an empty chain in memory, and mined on it if mining was on. That happened whatever the cause: a storage format or network era it does not read, a directory another process has open, or a disk error. `irondagd` now exits with the reason, as it already did when the stored chain would not load.
- **A node forwards the transactions its peers send it.** A transaction travelled one hop: the node it was sent to pushed it to its peers, and they put it in their pools and stopped. In load test 8, 77,109 transfers entered through a node connected to node A only; A's blocks carried 85,373 transactions and B's 286. A transaction received from a peer and accepted by the pool now goes on to up to max(3, sqrt(peers)) other peers, never to the one it came from; a node that has seen it drops the copy. One the pool refuses goes no further. Each peer has its own queue and one task writing from it, so a slow peer holds up neither the peer that sent the transaction nor the others. A queue holds at most 16 MiB, about 2,200 ML-DSA-87 transfers. Past that a transaction is not forwarded to that peer, which is logged; it stays in the node's own pool and still goes to the other peers.
- **A saved peer that cannot be dialled is forgotten.** At startup a node puts every peer it saved in its peer list and dials it, and only a connection's cleanup took an address out again, so a saved peer that never answered stayed in the list until the next restart: the node sent it every block, offered it in peer exchange and saved it again. Inbound peers are saved under the address they came from, which behind NAT is a port that soon stops answering, so these piled up; on the testnet each node held 16 old ports of one home address and logged a failed dial to them every few minutes. A failed dial now drops a saved peer with no connection from the peer list and storage. Configured peers are still redialled from the config, and the peer exchange can bring others back.
- **A busy gossip stream is no longer dropped, and a broken one is no longer written to.** The 10 s limit on a gossip write also counted the time it waited behind other writes to that peer, so a long queue dropped a stream that still worked. In load test 6, 4,008 of the entry node's writes passed the limit and 2,188 accepted transfers were never mined. The wait and the write now have 10 s each: a write that waits too long is skipped and the stream kept, and only a write that stalls drops it. Also, a write cut off part way, by the timeout or by an RPC client that disconnected, left the stream open for the writes behind it, so the peer read garbage and counted it against the sender. Such a stream is now reset. Replies on the gossip stream, which had no limit, get 60 s.
- **A peer that lost its gossip stream is reconnected.** A write to a peer's gossip stream that takes over 10 s drops the stream, and a connection takes only its first gossip stream, so nothing replaced it. The peer stayed connected and synced, but the node pushed it no blocks or transactions, and skipped it without a warning. On the testnet node A's write of a full block to node B timed out at 22:17 UTC on 2026-12-13, and for almost six hours B saw A's blocks only by syncing every 16 s, pausing its mining each time; its blocks carried almost no transactions, since each sender's next transfer reached it before the block holding the previous one. Every 16 s the node now checks its connected peers, and closes the connection of one that has had no gossip stream on two checks in a row, so the peer that dialled it dials again and both get new streams. A block not sent to a connected peer for want of a stream is logged as a warning; one not sent to a known peer the node has no connection to, such as an old port of a peer, stays a debug line, since that is normal (testnet26 first warned for those too, 16 lines a block).
- **A queued transaction is mined after a peer's block applies its predecessor.** A transaction whose nonce is ahead of the sender's waits in a future queue. It moved to the pool when a transaction with the sender's next nonce arrived, or when one of the node's own blocks applied, but not when a peer's block or a branch switch applied the earlier nonce. It then waited until it expired after 5 minutes. Under load a relayed transaction often arrives before the block with its predecessor, and the 2026-12-13 load test on testnet23 lost 520 of 9,695 accepted transfers this way. Before each block template, queued transactions whose sender's nonce has caught up now move to the pool.
- **The mempool refuses padded transactions.** The fields that once held Ed25519 and ECDSA signatures are not covered by the transaction hash, and nothing reads them when a post-quantum signature is present. Anyone passing a transfer on could fill them with megabytes of junk: the copy stayed valid, paid no more, and took pool and block space. Such a copy is now refused at admission, and the real one can still come in. Blocks that contain one stay valid, because refusing them would be a consensus change.
- **Transactions waiting for an earlier one of their sender take at most 128 MiB in all.** The queue that holds them allowed 16 for each sender and had no limit across senders. Keys are free, the queue does not check that the sender can pay, and one transaction can carry 128 KiB of data, so a peer could make a node hold as much as it could send in 5 minutes. At the limit, about 17,000 plain ML-DSA-87 transfers, the queue refuses new ones: RPC callers get an error, and a peer that gossiped one is not penalised. Transactions whose turn has come still go to the pool.
- **Block RPC replies report the block's own values.** `eth_getBlockByNumber`, `eth_getBlockByHash` and `irondag_getBlocksByStream` returned zero for `nonce`, `difficulty` and `totalDifficulty`, a `stateRoot` and `receiptsRoot` derived from the block hash, and a `size` that counted 200 bytes for each transaction where an ML-DSA-87 transfer takes about 7.4 KB. They now return the header's nonce, difficulty, work and state root, the real size and the 30,000,000 gas limit; `receiptsRoot` is zero, since blocks commit none. The `irondag_block_size_bytes` metric uses the same size, and the explorer shows the nonce in full.
- **The mempool keeps to its size cap.** At the cap (60,000 transactions for Stream A, 30,000 for Stream B) a new transaction evicted the cheapest one if it paid more, and went in either way. When every transfer paid the same fee nothing was evicted, so the pool grew without limit. A full pool now refuses a transaction that does not pay more than the cheapest one it holds: RPC callers get an error, and a peer that gossiped it is not penalised. With both streams mining and one pool full, new transactions go to the other. A queued transaction whose turn comes while the pool is full waits in the queue. Transactions of a block that was not added still go back whatever the size. Also, a transaction moved from the queue to the pool lost its entry in the duplicate check, so a second copy could enter the pool; it keeps it now.
- **The mempool is limited by memory as well as by count.** It held up to 60,000 transactions for Stream A and 30,000 for Stream B, whatever their size, and one transaction can carry 128 KiB, so a full pool could take about 12 GB. The two pools now also stop at 512 MiB and 256 MiB; plain ML-DSA-87 transfers still reach the counts first. A full pool takes a new transaction only in place of cheaper ones that together pay less than it does.
- **The mempool checks that the sender can pay.** `eth_sendRawTransaction` already refused a transaction whose value and fee exceed the sender's balance, but one that arrived from a peer was not checked. A full pool gives a place to a transaction that pays more than the cheapest one it holds, so keys with no funds could name a high fee and push paying transactions out. The pool now refuses a transaction its sender cannot pay for on its own, from any source. A peer that relayed one is not penalised, because the block that funds the sender may not have arrived yet; the transaction has to be sent again then.
- **A full block fits once the miner signs it.** The miner trimmed a block's transactions to the 4 MiB limit, then added the ML-DSA-87 header signature and public key (about 7.2 KB) after mining. A full block came out a few KB over, so the node's own check refused it, and no other node would have taken it either. Once a node's pool held more than one block of transactions, every block it mined was discarded, and the transactions stayed in the pool. Trimming now sizes the block with a placeholder signature of the final length. Found by the 2026-12-13 load test, where one testnet node mined nothing for six hours.
- **A peer is not banned for relaying transactions the pool cannot take.** A node penalized the peer for every relayed transaction its pool refused, and banned it after 50. Refusals that say nothing bad about the relay counted too: a transaction already held or already mined, a nonce too far ahead, a full queue for the sender. Peers see the chain at different moments, so under load these are routine, and honest peers would ban each other. These refusals are now a separate error, `PoolRejected`, and the transaction is dropped without a penalty. A bad signature, hash or chain ID, or a fee below the floor, still counts toward a ban. RPC callers see the same error text as before.
- **Relaying many transactions no longer gets a peer banned.** Every message from a peer counted toward a limit of 3,000 a minute, and a peer over it was banned. Each relayed transaction travels as its own message, so a node relaying more than about 50 transactions a second was banned by the peer receiving them; that capped throughput near 50 TPS, and peers sending one node a combined flow above it could make its peers cut it off. Gossiped transactions now take from their own per-peer budget (6,000 at once, 300 more each second) and never count toward the message limit. One over the budget is dropped, without a ban. Other messages count as before.
- **A mined transaction is not mined again.** A block template took every transaction its pool held, including ones another block had already applied: a peer's block, which never cleared this node's pool, or one of the node's own blocks that was on a side branch when mined and so put its transactions back. The copy was skipped when its block applied, so balances stayed right, but it took block space. On the testnet 8 transactions filled 18 slots, one of them in four blocks over 31 seconds. A template now drops a transaction whose nonce is below its sender's nonce in the chain.
- **Gossiped transactions reach the mempool.** The node gave its mining manager to the network layer's block broadcaster but never to the connection handlers, so a node that received a transaction from a peer logged "No mining manager available" and dropped it. Only the node a transaction was sent to could mine it. The handlers now hold the mining manager, as a weak reference so the node's mining and network managers can still be dropped. With it, relayed blocks go out in compact form, as written, for the first time: a receiver rebuilds the block from its mempool and falls back to asking for the full block. Found when a transaction sent through a non-mining testnet node never reached a block.
- **Peer exchange works over connections a node dialled.** The peer-exchange channel and the peer limit were set on the network manager but not on the context the dialling side's connection handlers use, so a node never dialled the peers it heard of from a peer it had dialled, and the limit was not checked there. A node behind NAT, which only dials out, never learned new peers that way. The setters now update that context too.
- **Balances and nonces read right after a node restarts.** `eth_getBalance`, `eth_getTransactionCount` and the checks in the send methods read only the chain's in-memory account cache and took a miss as 0. The cache fills as accounts are used, so after a restart every account untouched since showed a zero balance and nonce, and the node refused its transactions for "insufficient balance". Chain state on disk was right throughout. A miss now reads the chain, which loads the account from the database. Found while sending test transactions through a restarted node.
- **`irondag_sendRawTransaction` gossips the transaction.** It queued the transaction only in the local mempool and never sent it to peers, so it reached a block only if the receiving node mined one. It now broadcasts it, as `eth_sendRawTransaction` already did. Found when a transaction sent through a non-mining node sat unconfirmed.
- **`GET /metrics` answers again.** The handler read the burned-fee total with `blocking_read` inside the async runtime, which panics, so every scrape closed the connection with no reply. The read now tries the lock first and blocks only through `block_in_place`, like the GhostDAG reads. Found while rolling out testnet16.
- **Two nodes dialling each other at once no longer fail auth.** A node can close a connection as a duplicate right after the listener's side of auth returns, and closing discards stream data the dialer hasn't acknowledged, so the dialer could lose the listener's proof and report "peer failed authentication: connection lost". ML-DSA-87's larger proofs made it more frequent. The listener now waits for the dialer to acknowledge its proof before returning.
- **gRPC v2 `GetBlocksBatch` no longer panics near the top of the block range.** It computed `start_block + count` unchecked, and release builds check overflow, so a request with `start_block` near `u64::MAX` panicked the handler. The v2 server (experimental, off by default) also has its first tests beyond `Call`.
- **Each RPC error code has one meaning.** `RPC_BLOCK_NOT_FOUND` and the unauthorized error both used -32001. Unauthorized keeps -32001 (what nodes send and clients check for) as the new `RPC_UNAUTHORIZED`. Block-not-found, which no method sends yet, moves to -32007. The gRPC mapping no longer has to match on the message text.
- **gRPC answers with the same errors as JSON-RPC.** Six gRPC methods (`GetBlockNumber`, `GetBalance`, `GetTransactionCount`, `GetPeerCount`, `GetGasPrice`, `GetCode`) answered `0x0` or `0x` whatever went wrong, so a call refused for a missing API key, a bad address or a rate limit looked like a real zero. The others reported every error as `Internal`. JSON-RPC errors now map to the matching gRPC code (`Unauthenticated`, `InvalidArgument`, `NotFound`, `Unimplemented`, `ResourceExhausted`, `Unavailable`, `Internal`), and the gRPC server has its first tests.
- **Snapshot RPCs stay inside the snapshots folder.** `irondag_createSnapshot` wrote into any `directory` the caller named (creating it), `irondag_listSnapshots` listed any directory, and `irondag_getSnapshotInfo` opened any `path`. An API key holder could write, list and open files anywhere the node process could. The first two now refuse `directory`, and `irondag_getSnapshotInfo` takes a bare file name (`filename`, or the old `path` key) checked against the names `irondag_listSnapshots` returns.
- **QUIC transport limits (roadmap 3.2).** P2P connections used quinn's defaults: 100 bidirectional and 100 unidirectional streams with no limit on a connection's receive window, so one peer could make a node buffer hundreds of megabytes it never reads (the node never accepted unidirectional streams at all). Both the dialing and the listening side now allow 16 bidirectional streams, no unidirectional ones, 2 MiB unread per stream, 4 MiB per connection and 4 KiB datagram buffers. Against `examples/p2p_stress.rs`, four attacking connections now grow the victim by 21 MiB instead of 202 MiB. Numbers and bounds in `docs/P2P_TRANSPORT_LIMITS.md`.
- **A node that falls behind no longer bans its peers for it.** Gossip older than 5 minutes was treated as an invalid message: the receiver penalized the sender and, after five, banned it. But a node starved of CPU reads its queued messages late, so it punished honest peers for its own lag. That is how the 9 December stall began (node3 stalled 94 minutes, then banned node A). Late gossip is now dropped without a penalty, and clock-drift docking counts only timestamps ahead of this node's clock. Gossip more than 5 minutes ahead is still penalized, and the handshake still refuses a peer whose clock is more than 5 minutes off either way.
- **Shutting a node down releases its QUIC port and tells its peers.** `NetworkManager::shutdown` only signalled its tasks; the QUIC endpoint stayed open. Peers kept the dead connection until it timed out, and the socket stayed bound. Because it allows address reuse, a node started again on that port in the same process shared it with the dead socket, lost its handshake replies and could not reconnect. That made the nightly `test_network_partition_and_healing` and `test_node_failure_and_recovery` fail every night since at least 6 December. Shutdown now closes every connection (close code 4) and the endpoint. A new test that runs on every pull request checks that the port is free and the peer drops the connection.
- **Banning a peer no longer freezes the node (testnet stall, 2026-12-09).** A peer that sent 5 bad messages on one connection was banned while its handler held the peer scores lock, and the disconnect then took that lock again: the task waited on itself and the lock stayed taken. Every later block broadcast waited for it while recording its send results, so the block processor stopped and no block was added for 21 hours on both testnet nodes, while RPC and logs kept running. The ban is now decided under the lock and the peer disconnected after it is released (`penalize_and_disconnect_if_banned`). Both block broadcasts also release the peer list lock before their writes. A test bans a peer and fails with the old code.
- **Sync checks blocks in parallel and penalises a peer that sends a bad one (N-7).** Sync checked each downloaded block one at a time, so Stream B blocks (about 30 ms of Argon2d each) used one core during catch-up. Up to one check per Stream B worker now runs at once, and blocks are still added in the page's order. A block that fails the checks needing no chain state (`Blockchain::check_block`) used to end the session with no penalty; the peer is now penalised as on gossip, banned at once for a bad proof of work, and its connection closed when banned.
- **A parent that arrives after its child keeps that child in its children index (D-4).** `GhostDAG::add_block` set the added block's children to none, so a late parent lost the children that arrived before it, and a later child of that parent then wrote the shortened list to disk. Only the children index was wrong; the late-parent rebuild ran first and the DAG's scores and work were correct. Adding a block now leaves its stored children as they are.
- **Data directories carry a storage format stamp (R-4).** #140 changed how `Hash` and `Address` are encoded in stored values without a new era, so a data directory written by an era-3 build before it passed the era check and was then misread. A fresh directory is now stamped `__storage_format__` = 2 next to `__network_era__`, and a directory stamped with another format is refused with `WrongStorageFormat`. An era-3 directory from before the stamp opens only if a stored block decodes in format 2 under its own hash's key; it is then stamped, so the testnet14 nodes upgrade in place. Otherwise it is refused: move it away and resync from genesis.
- **Node builds cannot turn classical transaction signatures back on.** `Blockchain::set_allow_classical_signatures` now exists only under `cfg(test)` and the `test-support` feature, like `add_block_unchecked`, so no node code path can make consensus accept ECDSA or Ed25519 again. Comments on `Transaction` that still described Ed25519 as the main signature are corrected. No consensus or wire change.
- **GhostDAG scores blocks parents first when it rebuilds its blue set.** The rebuild (stale checkpoint, `rebuild_from_scratch`, start without a checkpoint) gave scores in BFS order, so a child could score no higher than a parent and the rebuilt work could differ from `CanonicalDag`'s. Scores now come from one parents-first pass: the highest parent score plus one.

## [0.3.x-testnet] - 2026-04-10

### Testnet LIVE Status
- **Infrastructure**: Two-node cluster operational (node A mining, node B syncing)
- **Mining**: BraidCore active: Stream A (Blake3, ~10s) and Stream B (KHeavyHash, ~5s) mining. Stream C available via --enable-stream-c flag
- **Block Height**: 150+ and growing
- **P2P**: QUIC transport fully operational (TLS, gossip, sync, ML-KEM-768 key exchange)
- **Explorer**: Live at https://explorer.irondag.io
- **Faucet**: Enabled, mints 10 IDAG per request via direct balance credit
- **RPC**: All standard eth_* methods + irondag_faucet + irondag_getBlocksByStream operational

### Fixed
- Gossip handshake endianness (to_le_bytes -> to_be_bytes) preventing peer sync
- Catch-up loop retry (10x with 2s delay instead of immediate give-up)
- Sync continuity filter cascade (boundary blocks at from_block now pass validation)
- TOFU identity auto-registration for QUIC-connected peers
- Difficulty oscillation (MAX_DIFFICULTY 32->28, 1.5x/0.67x damping)
- Faucet enabled for production (direct mint via set_balance)

### Known Issues
- CORS wildcard on .31 reflects any origin (needs restriction)

## [0.3.x-hotfix] - 2026-04-08 — Sync Resilience Hardening

### Fixed — Sync Stall Prevention
- **235d484** – Prevent sync stall on all-orphaned block batches (`network.rs`)
- **da30fc6** – Prevent sync stall on all-orphaned batches in `full_sync_quic`/`full_sync` (`sync.rs`)

### Fixed — Block Retention and Parent Resolution
- **cb79df4** – Retain orphaned blocks across sync batches for parent resolution (`sync.rs`)
  - Orphan pool persists across batches; parents resolved when they arrive later

### Fixed — Fork Recovery and Storage Integrity
- **16105c7** – Clear all sled data (DAG edges, account state) during chain fork resync (`storage.rs`, `blockchain/mod.rs`)
- **f669ff4** – Clear local chain when peer has significantly more blocks to prevent DAG tip contamination (`sync.rs`)

### Fixed — IBD Mining Safety
- **cb1b2b4** – Pause mining during IBD to prevent DAG tip contamination from concurrent block production (`mining.rs`, `sync.rs`, `node/mod.rs`)
  - All three BraidCore mining streams pause automatically during Initial Block Download
  - Mining resumes after IBD completes; uses `scopeguard` for safety

---

## [0.3.x] - 2026-04-03

### Added
- Noise Protocol XX encryption for P2P connections (snow 0.9)
- --no-noise CLI flag for backward compatibility
- ZK state transition circuit (Groth16/BN254) for Stream C
- ZK proving key generation binary (zk_setup)
- ZK proof generation in Stream C mining (behind `privacy` feature flag)
- ZK proof verification in block validation (soft enforcement)
- Sled production tuning with StorageConfig
- Criterion storage benchmarks
- BUSL 1.1 license (Change Date: April 1, 2030)

### Fixed
- --rpc-no-auth CLI flag restored (was broken as no-op)
- Noise peer integration with 5s handshake timeout

### Added - Testing Plan & Verification (Feb 16, 2026)
- **docs/TESTING_PLAN.md** – Feature verification (auth, rate limit, cross-shard) and integration testing plan
- **docs/IMPLEMENTATION_VERIFICATION_CODEBASE.md** – Codebase evidence for all claimed implementations
- **RPC auth/rate limit tests** – `rpc_auth_rate_limit.rs`: 6 tests for API key auth, PerIpRateLimiter
- **scripts/integration_two_nodes.ps1** – 2-node sync integration script (ports 8080/8082)
- **scripts/local_two_nodes.ps1** – Node 2 port 8081→8082 to avoid sync server conflict

### Added - Phase 6: Shard State Synchronization (Feb 16, 2026)
- **Documentation**: Phases 1–5 (cross-shard flow) now fully documented in `SHARDING_OPTIMIZATION.md` and `docs/PHASE6_COMPLETION_PLAN.md`
- **StateSync message handler** – Receives cross-shard block height notifications, updates `cross_shard_block_heights`
- **`record_shard_block_height()`** / **`get_cross_shard_block_height()`** – Track known block heights per shard
- **`broadcast_block_height()`** / **`send_state_sync()`** – Main chain broadcasts block height to all shards when block mined
- **Mining integration** – `process_blocks` notifies ShardManager of new block height when sharding enabled
- **Phase 6 completion plan** – `docs/PHASE6_COMPLETION_PLAN.md` documents remaining gaps (start_receipt_processing, tx routing, ordering, catch-up)

### Changed - Token Ticker Rebrand (Jan 31, 2026)
- **MSHW → IDAG**: Rebranded token ticker across entire codebase
  - **Q** = Quantum (Post-Quantum Cryptography differentiator)
  - **MON** = IronDAG (brand tie-in)
- Updated 52 files: Rust source, smart contracts, desktop app, explorer, documentation, wiki
- Smart contract symbol now `IDAG` in `IronDAGToken.sol`
- **NOT changed**: `MSHWSYNC` protocol magic bytes (binary network identifier - changing would break network compatibility)

### Fixed - PoW Tests (Jan 31, 2026)
- Fixed 3 failing `pow::tests` that used difficulty=100 but got clamped to MAX_DIFFICULTY=16 (dev cap)

### Added - Multi-Node Sync Fix (Jan 24, 2026)
- **Storage Clear on Resync**: `clear_for_resync()` now clears both memory AND sled storage
- **BlockStore.clear_all()**: New method to remove all blocks from persistent storage
- **GhostDAG.clear()**: Reset DAG state including genesis, blue/red sets, scores
- **HybridDagStorage.clear()**: Clear hot cache and finalized blocks
- **HTTP API Port Auto-Derivation**: `http_api_port = p2p_port + 10` when not explicitly set
- **--peer Flag**: Fixed parsing bug - now properly connects to specified peers

### Fixed - Multi-Node Sync (Jan 24, 2026)
- **Parent Hash Validation**: Old genesis in storage blocked acceptance of peer's chain
- **HTTP Port Conflict**: Auto-derive HTTP API port to prevent binding conflicts
- **Peer Connection**: --peer flag was in skip list but value was never parsed
- **Fork Detection**: Full resync now properly clears storage before accepting peer blocks

### Tested
- **Multi-Node Sync**: Node 2 synced 394 blocks from Node 1 (395 blocks)
- **Fork Detection**: Chain fork detection and full resync working correctly
- **Storage Clear**: Verified old genesis removed before accepting peer chain

### Added - Performance Optimizations (Jan 2026)
- **SIMD-Accelerated Mining**: AVX2/SSE2 XOR operations with scalar fallback for cross-platform support
- **Zero-Allocation Mining Loops**: Pre-computed header bytes, thread-local buffers
- **Parallel Mining Optimization**: Clone once per thread instead of per iteration
- **RPC Validation Helpers**: Centralized `validate_address`, `validate_hash`, `parse_address`, `parse_hash`
- **RPC Error Code Constants**: Standard JSON-RPC 2.0 error codes (-32700, -32600, etc.)
- **RPC Metrics**: Request count, duration histogram, error tracking via Prometheus
- **Sync Performance**: O(1) short ID lookup via HashMap, cached timestamp, FIFO orphan eviction, move semantics

### Changed - Smart Contract Interaction (Jan 2026)
- **eth_getStorageAt RPC Method**: Read contract storage slots by address and position
- **Database Storage Layer**: Persistent contract storage with composite keys `[address + storage_key]`
- **EVM Storage Interface**: Executor methods for reading persistent storage
- **Storage Value Handling**: 32-byte storage values returned as hex strings
- **Contract Bytecode Persistence**: Verified 634-character bytecode persistence

### Fixed
- **Storage Access**: Implemented missing database integration for contract storage
- **EVM Executor**: Added database-backed storage methods
- **RPC Integration**: Connected storage layer to JSON-RPC API
- **Duplicate Function Definitions**: Removed redundant parse_address/parse_hash in rpc.rs

### Performance
- **Mining**: SIMD XOR ~3-5x faster than scalar operations
- **Sync IBD**: Pre-allocation and O(1) lookups reduce memory churn
- **RPC**: Validation happens once at entry point, errors tracked for observability

### Documentation
- Added `PHASE2_4_COMPLETE.md` with implementation details
- Added `SANITY_CHECK_ANALYSIS.md` with pending verification items
- Updated `STATUS.md` with the contract interaction work
- Updated `TECHNICAL_STATUS.md` with contract interaction status
- Updated `README.md` to reflect smart contract capabilities
- Updated `CHANGELOG.md` with optimization commits

### Next Priorities
- ✅ **COMPLETED**: Contract interaction testing (read operations)
- ✅ **COMPLETED**: Performance optimizations (SIMD, RPC, sync)
- ✅ **COMPLETED**: Multi-node synchronization (storage clear, fork detection)
- ✅ **COMPLETED**: Testing plan and RPC auth/rate-limit tests
- ⚠️ **PENDING**: Feature verification and integration testing (docs/TESTING_PLAN.md)
- ⚠️ **PENDING**: Storage write persistence verification (sanity check)
- ⚠️ **PENDING**: ERC-20 token deployment and testing
- **NEXT**: Phase 6 sharding completion: start_receipt_processing, tx routing
- Production mining configuration (remove dev mode difficulty override)

---

## [0.2.0] - 2026-01-15

### Added - MetaMask/Web3 Compatibility (Jan 2026)
- **EIP-155 Transaction Hashing**: Full support for chain ID replay protection
- **ECDSA Signature Verification**: Support for both legacy (v=27/28) and EIP-155 formats
- **Smart Contract Deployment**: Verified working via ethers.js and MetaMask
- **HTTP Buffer Size**: Increased to 1MB to support large contract deployment payloads
- **JSON-RPC Batch Requests**: Full support for ethers.js batch request format
- **Connection Stability**: Added `Connection: close` header to prevent ECONNRESET errors
- **Transaction Hash Matching**: Transaction hashes now match MetaMask/ethers.js expectations exactly

### Fixed
- **Mining Difficulty**: Forced difficulty to 1 for instant dev block generation (commit d2ae747)
- **Block Validation**: Correct hash algorithm selection per stream type (Blake3/KHeavyHash/Keccak256) (commit d2ae747)
- **Transaction Pool**: Re-add transactions to pool if block rejected to prevent loss (commit d2ae747)
- **RPC Methods**: Improved eth_getBlockByNumber, eth_sendRawTransaction, eth_getTransactionReceipt (commit bfcd41e)
- **HTTP Payload Handling**: Fixed ECONNRESET for contract deployments (commit 6e523d4)

### Documentation
- Updated `TECHNICAL_STATUS.md` with the Web3 compatibility details
- Updated `NEXT_PRIORITIES.md` with new priorities and completed achievements
- Updated `README.md` to reflect Web3 compatibility
- Updated `STATUS.md` with Jan 15 achievements

### Technical Details
- **Commit bfcd41e**: EIP-155 transaction hashing and signature verification fixes
- **Commit d2ae747**: Mining & validation fixes for instant dev blocks
- **Commit 6e523d4**: Keep-Alive fixes for contract deployment
- **Commit b5a87f9**: Documentation updates

---

## [0.1.0] - 2026-01-14

### Added - Fine-Grained Locking Architecture (Jan 2026)
- **Lock-Free Account Storage**: Implemented DashMap for unlimited concurrent reads
- **Separate Lock Domains**: Split monolithic blockchain lock into independent domains
- **Async/Sync Safety**: Added tokio::task::block_in_place wrappers
- **RPC Performance**: Achieved <100ms response time (was 30+ seconds)
- **Zero Lock Contention**: Mining, RPC, stats, and desktop app all concurrent

### Changed
- Refactored blockchain state management for better concurrency
- Progressive testing approach (RPC-only → Stats → Mining → Full system)

### Fixed
- RPC timeout issues during mining operations
- Desktop app hanging/freezing
- Lock contention between concurrent operations

### Performance
- **Before**: 30+ second RPC timeouts, complete blocking during mining
- **After**: <100ms RPC response, zero contention, unlimited concurrent operations
- **Tested**: 1700+ blocks mined with active transaction processing

### Documentation
- Added `PHASE2_FINE_GRAINED_LOCKING_COMPLETE.md` with complete architecture details
- Updated `TECHNICAL_STATUS.md` with the locking results
- Updated `STATUS.md` with performance metrics

---

## [0.0.9] - 2026-01-13

### Added
- Release packaging scripts for Windows node distribution
- Desktop application installers (MSI and NSIS)
- Quick start guide for non-technical users
- `start_node.bat` launcher for easy node startup

### Documentation
- Created `QUICK_START.md` for user-friendly getting started guide
- Created `RELEASE_READY.md` with distribution checklist
- Added `release/README.txt` for node package instructions

---

## [0.0.8] - 2026-01-12

### Added
- MetaMask connectivity testing and verification
- EVM integration for smart contract support
- JSON-RPC API compatibility with Ethereum tools
- Chain ID configuration (default: 0x53a / 1338)

### Fixed
- net_version parse error handling
- MetaMask RPC method compatibility

### Documentation
- Created `METAMASK_CONNECTION_GUIDE.md`
- Updated `JSON_RPC_API_GUIDE.md` with tested methods

---

## [0.0.7] - 2026-01-10

### Added
- Automatic port conflict resolution for HTTP API and RPC servers
- Port fallback mechanism (tries up to 10 alternative ports)
- Improved error handling for "address already in use" errors

### Fixed
- **Port Conflict Issue**: Fixed "Only one usage of each socket address... is normally permitted" error (commit 3174110)
- Node now automatically finds available ports and continues running

### Changed
- Both HTTP API and RPC servers now have automatic port conflict detection
- No manual intervention needed for port conflicts

---

## Earlier Versions

### [0.0.6] - Core Blockchain Implementation
- Real Proof-of-Work mining (Blake3, KHeavyHash)
- GhostDAG consensus with persistent storage
- Hybrid storage (RAM + sled database)
- Transaction processing and validation
- BraidCore mining architecture

### [0.0.5] - Storage & Persistence
- Integrated sled database for block storage
- Hybrid RAM + disk storage architecture
- Block pruning and caching
- State persistence across restarts

### [0.0.4] - Network Layer
- P2P networking with multi-node communication
- Block propagation
- Transaction propagation
- Peer discovery

### [0.0.3] - Consensus Layer
- GhostDAG implementation
- DAG block structure
- Block validation
- Parent block selection

### [0.0.2] - Mining Implementation
- BraidCore mining (3 parallel streams)
- Stream A: ASIC mining (Blake3, 10s blocks)
- Stream B: CPU mining (KHeavyHash, 5s blocks) — GPU via OpenCL planned
- Stream C: ZK proofs (1s blocks) — BraidCore architecture
- Block rewards and tokenomics

### [0.0.1] - Initial Release
- Basic blockchain structure
- Transaction creation and signing
- Block creation
- Genesis block
- Python proof of concept

---

## Release Notes Format

Each version includes:
- **Added**: New features and capabilities
- **Changed**: Changes to existing functionality
- **Fixed**: Bug fixes and corrections
- **Performance**: Performance improvements and metrics
- **Documentation**: Documentation updates
- **Technical Details**: Commit hashes and technical implementation notes

---

## Versioning

We use [Semantic Versioning](https://semver.org/):
- **MAJOR**: Incompatible API changes
- **MINOR**: New functionality (backwards compatible)
- **PATCH**: Bug fixes (backwards compatible)

---

**Last Updated**: 2026-04-10  
**Current Version**: 0.3.x-testnet (Testnet LIVE)  
**Next Version**: 0.4.0 (Production Candidate)
