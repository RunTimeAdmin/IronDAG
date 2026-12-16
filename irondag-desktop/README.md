# IronDAG Desktop

**All-in-One Blockchain Experience** — Node control, wallet, mining, explorer, and metrics in one desktop application.

## ✨ Latest Update: Phase 2 Complete (January 2026)

**Performance Improvements:**
- ✅ **Zero Timeout Issues**: RPC calls now respond in <100ms (previously 30+ seconds)
- ✅ **Responsive UI**: No more freezing while mining is active
- ✅ **Concurrent Operations**: Mining, RPC, and UI all work simultaneously
- ✅ **Production Ready**: Tested with 1700+ blocks mined

**Backend Architecture:**
- Fine-grained locking eliminates UI blocking
- Lock-free account operations
- Safe async/sync mixing with tokio::task::block_in_place

---

## Features

✅ **Node Dashboard** — Monitor block height, transactions, peers, and mining status in real-time

✅ **Integrated Wallet** — Create wallets, check balances, and send transactions with post-quantum signatures (ML-DSA-87 by default; ML-DSA-65 keys still load, and SLH-DSA-SHA2-192s or, experimentally, SQIsign level III are optional)

✅ **One-Click Mining** — Start/stop BraidCore Mining (ASIC and CPU streams) with a single button (GPU planned)

✅ **Live Explorer** — Browse recent blocks, view DAG statistics (blue/red blocks), and monitor network performance

✅ **Performance Metrics** — Real-time TPS tracking and DAG consensus metrics

✅ **Address Book** — Save and manage frequently used addresses with names and notes

✅ **Multi-Account Management** — Track multiple accounts and switch between them easily

✅ **Transaction History** — View transaction history for any address with detailed information

✅ **Native Desktop** — Built with Tauri (Rust + React) for Windows, macOS, and Linux

---

## Quick Start

### Prerequisites

1. **Rust** (for building Tauri backend)
2. **Node.js** (for React frontend)
3. **IronDAG Node** running on `127.0.0.1:8546`

### Installation

```bash
npm install
```

### Run Development Mode

**Terminal 1 — Start the IronDAG node:**
```bash
cd /path/to/irondag-blockchain
cargo run --bin irondagd
```

Wait for: `RPC server listening on 127.0.0.1:8546`

**Terminal 2 — Start the desktop app:**
```bash
cd /path/to/irondag-desktop
npm run tauri dev
```

The desktop window will open automatically.

---

## Usage

### Dashboard Tab
- View node status: height, transaction count, peer count, mining state
- **Start/Stop Mining** with one click
- View BraidCore details: block times, max txs, and rewards for all three streams

### Wallet Tab
- Enter any address (0x...) to view balance and nonce
- Balance shown in both raw hex and human-readable IDAG format

### Send Tab
- With no key loaded, the tab shows the same key screen as Settings:
  - **Create a key**: ML-DSA-87 (FIPS 204, NIST category 5) from a 32-byte seed by default. SLH-DSA-SHA2-192s (FIPS 205, hash-based) and, experimentally, SQIsign level III (about 435 bytes per transaction, not a NIST standard yet; its key and backup are the 417-byte secret key rather than a seed) are the other choices
  - **Import a backup**: a backup names its scheme (`ml-dsa-87:0x...`). One with no prefix (`0x` and 64 hex digits) is read as ML-DSA-65; those keys still load and sign. Ed25519 keystores are not accepted by the post-quantum chain
  - **Save to keystore**: a new or imported key is only in memory until you save it under a password of at least 12 characters. Only a saved key can send
  - **Unlock**, **Lock**, **Show backup**, **Change password** and **Delete keystore**
- **Send Transaction**: Enter recipient, value (IDAG), fee (IDAG) and the keystore password
- Transaction signed locally and submitted via `irondag_sendRawTransaction`

### Explorer Tab
- View recent blocks with hash, timestamp, and transaction count
- DAG statistics: total blocks, blue/red blocks, avg txs per block
- Auto-refreshes every 10 seconds

### Metrics Tab
- Real-time TPS (60-second window)
- Network performance metrics

### History Tab
- View transaction history for any address
- Filter by address, transaction type, or date range
- Detailed transaction information (hash, from, to, value, fee, status)
- Export transaction history

### Address Book (Send Tab)
- **Add Contact**: Save frequently used addresses with names and notes
- **Remove Contact**: Delete contacts you no longer need
- **Quick Select**: Select from saved contacts when sending transactions
- Data persisted to `address_book.json` in app directory

### Multi-Account Management (Wallet Tab)
- **Add Account**: Track multiple wallet addresses with custom names
- **Remove Account**: Remove accounts you no longer need
- **Switch Accounts**: Quickly switch between tracked accounts
- **Account Overview**: View all accounts and their balances at a glance
- Data persisted to `accounts.json` in app directory

---

## Building for Production

### Windows (x64)

**Prerequisites:**
1. Install [Visual Studio Build Tools 2022](https://visualstudio.microsoft.com/downloads/)
   - Select "Desktop development with C++"
   - Select "Windows 10/11 SDK"
2. Install [Node.js 18+](https://nodejs.org/)
3. Install [Rust](https://rustup.rs/)

**Build Steps:**
```bash
# Install dependencies
npm install

# Build the application
npm run tauri build
```

**Output:**
- MSI Installer: `src-tauri\target\release\bundle\msi\IronDAG-Desktop_0.1.0_x64_en-US.msi`
- Portable EXE: `src-tauri\target\release\irondag-desktop.exe`

**Installation:**
- Double-click the MSI installer
- Follow the installation wizard
- Application will be installed to `C:\Program Files\IronDAG Desktop`
- Desktop shortcut created automatically

**System Requirements:**
- Windows 10/11 (64-bit)
- 4GB RAM minimum, 8GB recommended
- 500MB disk space
- Internet connection for blockchain sync

### macOS
```bash
npm run tauri build
```
Output: `src-tauri/target/release/bundle/dmg/IronDAG-Desktop_0.1.0_x64.dmg`

### Linux
```bash
npm run tauri build
```
Output: `src-tauri/target/release/bundle/appimage/irondag-desktop_0.1.0_amd64.AppImage`

---

## Security Notes

- **Keystore**: the key is encrypted with AES-256-GCM under a key derived from your password with Argon2id (64 MiB, 3 passes). There is no way to recover a forgotten password, so keep a backup of the key. Keystores from before this format still open; changing the password rewrites them.
- **Contacts and accounts** are encrypted with a key kept in the keystore, and cannot be read or changed while it is locked. Before that, and after you delete the keystore, they are plain JSON.
- **Sending** asks for the keystore password each time, and only signs for chain 11569.
- **Node connection**: `https://`, or `http://` to this machine. The node's API key (Settings) is kept in memory only and cleared when the endpoint changes. A node started from the app gets a random key of its own, and stops when the app closes.
- If the node does not answer a send, the wallet shows the transaction hash and says it may have been sent. Check the hash before sending again.
- An unlocked key is in this program's memory until you lock it or close the app. Hardware wallets are not supported.

---

## Troubleshooting

### "Failed to fetch status" or "Connection Error"
**Problem**: Desktop app cannot connect to the blockchain node

**Solutions:**
1. **Ensure Node is Running**:
   ```bash
   cd /path/to/irondag-blockchain
   cargo run --release --bin node
   ```
   Wait for: `✅ JSON-RPC server listening on http://127.0.0.1:8546`

2. **Check Node Health**:
   ```powershell
   # Windows PowerShell
   Invoke-WebRequest -Uri 'http://127.0.0.1:8546' -Method POST -ContentType 'application/json' -Body '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
   ```
   Should return: `{"jsonrpc":"2.0","result":"0x...","id":1}`

3. **Verify Port**: 
   - Node RPC must be on port `8545`
   - Desktop app expects `http://127.0.0.1:8546`
   - Check firewall isn't blocking port 8546

4. **Check Logs**:
   - Node logs: `irondag-blockchain/node.err`
   - Desktop app console: Open DevTools (Ctrl+Shift+I)

### "Connection hangs" or "UI freezes"
**Problem**: Desktop app becomes unresponsive

**Solution**: This was fixed in Phase 2 (January 2026). Update to latest version:
```bash
git pull origin master
cd irondag-blockchain
cargo build --release --bin node
```
The issue was lock contention - now resolved with fine-grained locking.

### "No key loaded"
- Click "Create New Wallet" in the Send tab first

### "Invalid nonce"
- Wait for pending transactions to be mined
- Node's nonce doesn't match expected value

### "Insufficient balance"
- Wallet doesn't have enough IDAG + fee
- Use Wallet tab to check balance

---

## Tech Stack

- **Tauri 2.x** — Rust backend for native desktop
- **React 18** — Frontend UI framework
- **TypeScript** — Type-safe JavaScript
- **Vite** — Fast build tool
- **ml-dsa / slh-dsa** (RustCrypto) — Post-quantum transaction signing
- **sqisign-rs** — SQIsign level III signing (experimental accounts)
- **Reqwest** — HTTP client for RPC calls

---

## License

MIT License — See LICENSE file for details

---

## Links

- **Website**: [irondag.io](https://irondag.io)
- **Whitepaper**: [IronDAG Whitepaper](https://irondag.io/IronDAG_WHITEPAPER.html)
- **Explorer**: [Live Blockchain Explorer](https://irondag.io/explorer/)
- **Main Repo**: [irondag-blockchain](https://github.com/RunTimeAdmin/IronDAG)

---

**Built and operational today — not "coming soon".**

