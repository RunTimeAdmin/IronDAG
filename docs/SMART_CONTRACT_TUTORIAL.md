# Smart Contracts on IronDAG

IronDAG runs Solidity contracts on an EVM with Shanghai opcodes. The chain accepts only post-quantum signatures, though, and that changes which tools you can use:

| | Works? |
|---|---|
| Compile with `solc`, Hardhat or Foundry | Yes, with the EVM version set to `shanghai` |
| Read with ethers.js: balances, blocks, code, `eth_call` | Yes |
| Deploy or send with MetaMask, ethers.js, Hardhat or Foundry | No. They sign with ECDSA, and the node answers `-32004` |
| Deploy with the desktop wallet | No. It sends transfers only |
| Query events with `eth_getLogs` (`queryFilter` in ethers.js) | Yes, up to 10,000 block numbers a call |

## Network

| | |
|---|---|
| Chain ID | 11569 (0x2d31), the node's default. `--chain-id` sets another for a private chain |
| Currency | IDAG, 18 decimals |
| Block time | Stream A 10 s, Stream B 5 s |
| Gas limit | 30,000,000 per block |
| Local RPC | `http://127.0.0.1:8546` |
| Public testnet RPC | `https://explorer.irondag.io/rpc` |
| Explorer | `https://explorer.irondag.io` |

The public endpoint answers a short list of calls without a key: balances, blocks and the chain ID work, but `eth_call`, `eth_getCode`, `eth_estimateGas` and `eth_gasPrice` don't. To read contracts, run your own node (see [Getting Started](../wiki/Getting-Started.md)).

There is no faucet. Testnet IDAG comes from mining: run a node with `--miner-address` set to your own post-quantum address.

## Read from a node

With ethers.js version 6:

```javascript
const { ethers } = require('ethers');

const request = new ethers.FetchRequest('http://127.0.0.1:8546');
request.setHeader('X-API-Key', process.env.IRONDAG_API_KEY); // the node's API key
const provider = new ethers.JsonRpcProvider(request);

console.log((await provider.getNetwork()).chainId); // 11569n
console.log(ethers.formatEther(await provider.getBalance('0xAddress')), 'IDAG');

const contract = new ethers.Contract(address, abi, provider);
console.log(await contract.get());
```

`provider.getTransaction` fails with "missing r", because ethers.js expects an ECDSA signature on every transaction and IronDAG has none. `provider.getTransactionReceipt` and `waitForTransaction` work, and `provider.send('eth_getTransactionByHash', [hash])` returns the transaction as the node sends it.

Events work the same way. One call searches at most 10,000 block numbers, so give a range:

```javascript
const latest = await provider.getBlockNumber();
const events = await contract.queryFilter('ValueSet', Math.max(0, latest - 9_999), latest);
```

To follow new events, search the last 400 or so block numbers again each time. A block merged late can add events at a number you have already searched ([details](RPC_API_REFERENCE.md#eth_getlogs)). `contract.on(...)` works for a quick look, but it only searches above the last event it found, so it can miss one from a late block. It can also report the same event twice.

## Deploy a contract

Compile it first. For a file called `Storage.sol`:

```bash
npx solc@0.8.19 --bin --abi Storage.sol -o build/
```

From version 0.8.25 on, `solc` targets newer Ethereum rules by default and can use instructions this EVM doesn't have. Such a contract fails to deploy or fails when called. Set `evmVersion: "shanghai"` in Hardhat's compiler settings, or `evm_version = "shanghai"` in `foundry.toml`.

A deployment is a transaction with an empty `to` and the contract's init code as `data`. Sign it with a post-quantum key (ML-DSA-87, ML-DSA-65, SLH-DSA-SHA2-192s or SQIsign level III) and send it with [`irondag_sendRawTransaction`](RPC_API_REFERENCE.md#irondag_sendrawtransaction). There is no ready-made tool for this yet. The example to copy from is `irondag-blockchain/src/bin/tx_scenario.rs`: it uses the node crate's `Transaction` and `PqAccount` types, deploys a small counter contract in step 5 and then calls it.

- **Nonce:** it must equal the account's confirmed nonce, so an account gets one transaction into each block.
- **Gas limit:** it has to cover the code's intrinsic gas plus a surcharge for the signature type. `eth_estimateGas` includes the ML-DSA-87 surcharge.
- **Contract address:** it is in the receipt.

The explorer can't verify contract source code yet.

## The EVM

IronDAG uses **SputnikVM** (evm crate) with **Shanghai** fork configuration:

- **Config**: `Config::shanghai()`
- **EVM Revision**: Shanghai (supports PUSH0 opcode from EIP-3855)
- **Precompiles**: 0x01 to 0x09 (ecrecover, sha256, ripemd160, identity, modexp, bn256 add/mul/pairing, blake2f), with Ethereum's Shanghai behaviour and gas costs (EIP-2565 modexp, EIP-1108 BN254, EIP-152 blake2f). 0x0a (KZG point evaluation) is Cancun and is not registered: a call to it acts like a call to an empty account. `ecrecover` verifies ECDSA, which is not quantum resistant; see D10 in the post-quantum threat model.
- **Block context**: BASEFEE and COINBASE return the block header's base fee and coinbase. BLOCKHASH(n) returns the hash of the block numbered n on the executing block's selected-parent chain, for the 256 numbers below its own. A block's number is its highest parent's plus one, so numbers can skip along that chain: a number with no block on it returns 0, as does any number outside the window. PREVRANDAO is keccak256("IronDAG-prevrandao" || selected parent hash). It is known before the block is mined and a miner can steer it by choosing parents, so contracts must not use it as randomness.
- **Fees**: the sender is charged gas used (after refunds) times the effective gas price, and keeps the rest of the fee. The effective price is the fee over the gas limit, or for a transaction with EIP-1559 fields the lowest of that, `max_fee_per_gas` and base fee plus `max_priority_fee_per_gas`. A `max_fee_per_gas` below the block's base fee makes the transaction invalid. Receipts report `gasUsed` and `effectiveGasPrice`.

Blob transactions (EIP-4844) and the other Cancun changes are not supported.
