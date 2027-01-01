# IronDAG Desktop

**All-in-One Blockchain Experience** — Node control, wallet, mining, explorer, and metrics in one desktop application.

Use it with the IronDAG testnet or a private chain. Testnet coins have no value.

---

## Features

✅ **Node Dashboard** — Monitor block height, transactions, peers, and mining status in real-time

✅ **Integrated Wallet** — Create wallets, check balances, and send transactions with post-quantum signatures (ML-DSA-87 by default; ML-DSA-65 keys still load, and SLH-DSA-SHA2-192s or, experimentally, SQIsign level III are optional)

✅ **One-Click Mining**: Start/stop BraidCore Mining (ASIC and CPU streams) with a single button (no GPU mining)

✅ **Live Explorer** — Browse recent blocks, view DAG statistics (blue/red blocks), and monitor network performance

✅ **Performance Metrics** — Real-time TPS tracking and DAG consensus metrics

✅ **Address Book** — Save and manage frequently used addresses with names and notes

✅ **Multi-Account Management**: Keep a named list of your addresses

✅ **Transaction History**: See the loaded key's transactions and export them

✅ **Native Desktop** — Built with Tauri (Rust + React) for Windows, macOS, and Linux

---

## Install

Download the file for your system from the newest `desktop-v...` [release](https://github.com/RunTimeAdmin/IronDAG/releases):

| System | File |
|---|---|
| Windows | `IronDAG-Desktop_<version>_x64-setup.exe` (for your user only) or `_x64_en-US.msi` |
| macOS | `_aarch64.dmg` (Apple silicon) or `_x64.dmg` (Intel) |
| Linux | `.deb`, `.rpm` or `.AppImage` |

The files have no Windows or Apple signature, so the system warns about them. To check that one was built from this repository, use the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify <file> --repo RunTimeAdmin/IronDAG
```

To build the app yourself, see [Building for Production](#building-for-production).

## Connect to a Node

The app needs an IronDAG node (`irondagd`), and the installers don't contain one. Download `irondagd` for your system from the newest `v...-testnet` [release](https://github.com/RunTimeAdmin/IronDAG/releases), or [build it](../wiki/Getting-Started.md).

### Let the app start the node

1. Rename the download to `irondagd` (`irondagd.exe` on Windows) and put it in the same folder as the app's own program. On Linux, also make it executable with `chmod +x irondagd`.
2. In the Dashboard tab, under Node Control, check the ports and click Start Node.

A node that mines needs a key loaded first (Send tab), so its rewards go to your address. Without an entry in Peers, the node isn't connected to anyone and builds a chain of its own.

If you click Start Node and `irondagd` isn't there, the message names the folder to put it in. On macOS, and with the AppImage, start the node yourself instead.

### Start the node yourself

```bash
./irondagd --disable-mining
```

Use the name of the file you downloaded.

1. Wait for `Node initialization complete - ready to accept RPC requests`.
2. Copy the `RPC API KEY` the node printed when it started.
3. In the Settings tab, paste it into API Key and click Set. Without it the Dashboard stays on "Not connected to node".

The node makes a new key at each start unless you give it one in the `IRONDAG_API_KEY` environment variable (at least 32 characters). The app forgets the key when it closes.

---

## Usage

### Dashboard Tab
- View node status: height, transaction count, peer count, mining state
- **Node Control**: start and stop nodes on this computer, read their logs and delete their data
- **Start/Stop Mining** with one click
- View BraidCore details: block times, max txs, and rewards for both streams

### Wallet Tab
- Enter any address (0x...) to view balance and nonce
- Balance shown in both raw hex and human-readable IDAG format

### Send Tab
- With no key loaded, the tab shows the same key screen as Settings:
  - **Create a key**: ML-DSA-87 (FIPS 204, NIST category 5) from a 32-byte seed by default. SLH-DSA-SHA2-192s (FIPS 205, hash-based) and, experimentally, SQIsign level III (about 435 bytes per transaction, not a NIST standard yet; its key and backup are the 417-byte secret key rather than a seed) are the other choices
  - **Import a backup**: a backup names its scheme (`ml-dsa-87:0x...`). One with no prefix (`0x` and 64 hex digits) is read as ML-DSA-65; those keys still load and sign. Ed25519 keystores are not accepted by the post-quantum chain
  - **Save to keystore**: a new or imported key is only in memory until you save it under a password of at least 12 characters. Only a saved key can send
  - **Unlock**, **Lock**, **Show backup**, **Change password** and **Delete keystore**
- **Send Transaction**: Enter recipient, value (IDAG), fee (IDAG) and the keystore password. The wallet fills in a fee from the node's gas price and your key type, and you can change it
- Transaction signed locally and submitted via `irondag_sendRawTransaction`

### Explorer Tab
- View recent blocks with hash, timestamp, and transaction count
- DAG statistics: total blocks, blue/red blocks, avg txs per block
- Auto-refreshes every 10 seconds

### Metrics Tab
- Real-time TPS (60-second window)
- Network performance metrics

### History Tab
- Lists the loaded key's transactions: hash, from, to, value, block, time, and whether one failed
- Shows the newest 500 transactions
- Export the list as CSV or JSON

### Address Book (Wallet Tab)
- **Add Contact**: Save frequently used addresses with names and notes
- **Remove Contact**: Delete contacts you no longer need
- Each address is saved once. To change its name or notes, remove the contact and add it again
- While the keystore is locked, contacts and accounts stay hidden. Unlock it in the Send or Settings tab
- Saved as `address_book.json` in the app's data folder (see [Where the App Keeps Its Files](#where-the-app-keeps-its-files))

### Multi-Account Management (Wallet Tab)
- **Add Account**: Track multiple wallet addresses with custom names
- **Remove Account**: Remove accounts you no longer need
- Saved as `accounts.json` in the app's data folder

### Where the App Keeps Its Files

The keystore, contacts, accounts, settings and the data of nodes the app starts are in one folder:

- Windows: `%APPDATA%\irondag`
- macOS: `~/Library/Application Support/irondag`
- Linux: `~/.local/share/irondag`, or `irondag` in `$XDG_DATA_HOME` if that is set

---

## Development Mode

You need [Rust](https://rustup.rs/), and [Node.js](https://nodejs.org/) 20.19 or later in the 20 series, or 22.12 or later.

```bash
cd irondag-desktop
npm install
npm run tauri dev
```

The desktop window opens by itself. In this mode Start Node also finds an `irondagd` built in the same checkout (`irondag-blockchain/target/`).

---

## Building for Production

### Windows (x64)

**Prerequisites:**
1. Install [Visual Studio Build Tools 2022](https://visualstudio.microsoft.com/downloads/)
   - Select "Desktop development with C++"
   - Select "Windows 10/11 SDK"
2. Install [Node.js](https://nodejs.org/) 20.19 or later in the 20 series, or 22.12 or later
3. Install [Rust](https://rustup.rs/)

**Build Steps:**
```bash
# Install dependencies
npm install

# Build the application
npm run tauri build
```

**Output:**
- Installers: `src-tauri\target\release\bundle\msi\IronDAG Desktop_<version>_x64_en-US.msi` and `src-tauri\target\release\bundle\nsis\IronDAG Desktop_<version>_x64-setup.exe`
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
Output: `src-tauri/target/release/bundle/dmg/IronDAG Desktop_<version>_aarch64.dmg` (`_x64.dmg` on an Intel Mac)

### Linux
```bash
npm run tauri build
```
Output: `IronDAG Desktop_<version>_amd64.AppImage`, a `.deb` and an `.rpm`, each in its own folder under `src-tauri/target/release/bundle/`

---

## Security Notes

- **Keystore**: the key is encrypted with AES-256-GCM under a key derived from your password with Argon2id (64 MiB, 3 passes). There is no way to recover a forgotten password, so keep a backup of the key. Keystores from before this format still open; changing the password rewrites them.
- **Contacts and accounts** are encrypted with a key kept in the keystore, and cannot be read or changed while it is locked. Before that, and after you delete the keystore, they are plain JSON.
- **Sending** asks for the keystore password each time, and only signs for chain 11569.
- **Node connection**: `https://`, or `http://` to this machine. The node's API key (Settings) is kept in memory only and cleared when the endpoint changes. Nodes started from the app share one random key, made when the app starts, and stop when the app closes.
- If the node does not answer a send, the wallet shows the transaction hash and says it may have been sent. Check the hash before sending again.
- An unlocked key is in this program's memory until you lock it or close the app. Hardware wallets are not supported.

---

## Troubleshooting

### "Not connected to node"

**Solutions:**
1. **Read the error shown with it**:
   - `Cannot connect to node`: the node isn't running, or uses another port. See [Connect to a Node](#connect-to-a-node)
   - `Unauthorized: Invalid or missing API key`: set the node's key in Settings. A node you restarted has a new one

2. **Check Node Health**:
   ```powershell
   # Windows PowerShell
   Invoke-WebRequest -Uri 'http://127.0.0.1:8546' -Method POST -ContentType 'application/json' -Body '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
   ```
   Should return: `{"jsonrpc":"2.0","result":"0x...","id":1}`

3. **Verify Port**: 
   - Desktop app expects `http://127.0.0.1:8546`, the node's default. Settings changes it

4. **Check Logs**:
   - Node logs: `node.err` in the node's data directory
   - Output of a node the app started: turn on Stream logs in Node Control

### "No key loaded"
- Create or import a key in the Send tab first

### "Invalid nonce"
- Wait for pending transactions to be mined
- Node's nonce doesn't match expected value

### "Replace Your Last Transfer?"
- Your last transfer is not in a block yet, and only one of the two can go through
- Cancel and wait to make both, or confirm to replace the last one with a fee more than 10% higher

### "Insufficient balance"
- Wallet doesn't have enough IDAG + fee
- Use Wallet tab to check balance

---

## Tech Stack

- **Tauri 2.x** — Rust backend for native desktop
- **React 19**: Frontend UI framework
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
- **Explorer**: [Live Blockchain Explorer](https://explorer.irondag.io)
- **Main Repo**: [irondag-blockchain](https://github.com/RunTimeAdmin/IronDAG)
