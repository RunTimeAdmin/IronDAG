# IronDAG Wallet Guide

There is one IronDAG wallet: the desktop app for Windows, macOS and Linux. It is testnet software, so don't keep anything in it that you can't lose.

IronDAG has no mobile, web or hardware wallet, and no command-line wallet. There is no IronDAG wallet on PyPI, npm or crates.io. If you find one, we didn't make it. An earlier version of this guide described some of these, and they never existed.

## Install

Download the installer for your system from the project's [releases page](https://github.com/RunTimeAdmin/IronDAG/releases) (the releases named "IronDAG Desktop"). Check it against the `SHA256SUMS` file in the same release:

```bash
# Linux (on macOS, use: shasum -a 256 <file>)
sha256sum <file>
```

```powershell
# Windows
Get-FileHash <file>
```

To build it yourself, follow the [desktop README](../irondag-desktop/README.md).

The wallet talks to an IronDAG node, by default at `http://127.0.0.1:8546`. It can start one for you from the Dashboard tab. You can also enter another node's URL, which must use `https` unless the node is on the same computer.

## Create a key

Open the Send tab or Settings and create a key. Three kinds are offered:

| Key | Notes |
|---|---|
| ML-DSA-87 | The default |
| SLH-DSA-SHA2-192s | Rests on hash functions only; its signatures are larger |
| SQIsign level III | Experimental and testnet only: not a NIST standard, not audited |

A new key is only in memory until you save it. Save it to the keystore under a password of at least 12 characters. The wallet sends only from a saved key.

## Back up the key

Use **Show backup** and keep a copy offline. The backup is a line of text that starts with the kind of key, for example `ml-dsa-87:0x...`. There is no seed phrase.

Anyone who has the backup can spend your coins. If you lose both the backup and the password, nobody can recover the key.

To restore it, choose **Import a backup**, paste the whole line and save it under a new password. This is also what to do if you forget the password.

## Receive

Give the sender your address, which starts with `0x`. The Wallet tab shows the balance of any address.

To get testnet IDAG, mine it: see the [mining guide](../docs/MINING_GUIDE.md). There is no faucet and no [staking](STAKING_GUIDE.md).

## Send

In the Send tab, enter the recipient, the amount and your keystore password. The wallet fills in a fee from the node's gas price and your kind of key, and you can change it. It signs on your computer and sends only the signed transaction to the node.

An address can have one transaction in each block, so wait for the first to go in before you send a second. If you send again too soon, the wallet asks whether to replace the first one. Only one of the two can go through, and the node takes the new one if its fee is more than 10% higher. The wallet forgets a waiting transfer when you close it.

The History tab lists an address's transactions. One marked Failed did not move its amount, though the sender still paid the fee. A contract can refuse a transfer this way. A node will not undo a block that is 200 or more places below the newest one in its applied order; that is what the RPC's `finalized` tag means.

The wallet cannot deploy or call contracts. A plain transfer to a contract works. MetaMask and other Ethereum wallets can read balances but cannot send, because IronDAG accepts only post-quantum signatures.
