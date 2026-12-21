# Deploying Smart Contracts on IronDAG

> **Read this first.** Since network era 4 the chain accepts only transactions with a post-quantum signature. MetaMask, ethers.js, Hardhat and Foundry sign with ECDSA, so the node refuses everything they send with error `-32004`, deployments included. The sections below that send or deploy with those tools (Using MetaMask, Send Transaction, Deploy with ethers.js, Hardhat, Foundry) do not work on IronDAG today. They can still read state: balances, blocks, receipts and `eth_call`.
>
> No wallet deploys contracts yet; the desktop wallet sends transfers. A deployment is a transaction with an empty `to` and the contract's init code as `data`, signed with a post-quantum key (ML-DSA-87, ML-DSA-65, SLH-DSA or SQIsign) and sent with [`irondag_sendRawTransaction`](RPC_API_REFERENCE.md#irondag_sendrawtransaction). `irondag-blockchain/src/bin/tx_scenario.rs` does this with the node crate's `Transaction` and `PqAccount` types (step 5 deploys a counter contract).

## Prerequisites

### Required Tools

- **MetaMask** browser extension or mobile app
- **Node.js** 16+ and npm/yarn
- **ethers.js** v5 or v6
- **Solidity compiler** (solc) or **Hardhat/Foundry**

### Install Dependencies

```bash
npm install ethers
```

Or with yarn:
```bash
yarn add ethers
```

---

## Network Configuration

### Chain ID

The public testnet uses chain ID **11569** (0x2d31), the node's default. `--chain-id` sets another for a private chain.

### RPC URL

| Environment | URL |
|-------------|-----|
| Local node | `http://localhost:8546` |
| Testnet (read-only methods, no key) | `https://explorer.irondag.io/rpc` |

### Block Explorer

- **Local**: Not available (use RPC directly)
- **Testnet**: `https://explorer.irondag.io`

### Network Parameters

| Parameter | Value |
|-----------|-------|
| Chain ID | 11569 (0x2d31) |
| Currency Symbol | IDAG |
| Currency Decimals | 18 |
| Block Time | Stream A 10 s, Stream B 5 s (BraidCore) |
| Gas Limit | 30,000,000 per block |
| Gas Price | `eth_gasPrice`: the base fee plus 0.1 gwei |

---

## MetaMask Configuration

MetaMask can read balances and call contracts on IronDAG but cannot send (see the note at the top).

### Add IronDAG Network

1. Open MetaMask
2. Click network dropdown → "Add Network"
3. Click "Add a network manually"
4. Enter details:

| Field | Value |
|-------|-------|
| Network Name | IronDAG Testnet |
| RPC URL | http://localhost:8546 (or your node) |
| Chain ID | 11569 |
| Currency Symbol | IDAG |
| Block Explorer URL | (optional) |

5. Click "Save"

### Get Testnet Tokens

There is no faucet (`irondag_faucet` is disabled). Testnet IDAG comes from mining: run a node with `--miner-address` set to your wallet's post-quantum address, and block rewards go there.

---

## Supported EVM Features

### EVM Configuration

IronDAG uses **SputnikVM** (evm crate) with **Shanghai** fork configuration:

- **Config**: `Config::shanghai()`
- **EVM Revision**: Shanghai (supports PUSH0 opcode from EIP-3855)
- **Precompiles**: 0x01 to 0x09 (ecrecover, sha256, ripemd160, identity, modexp, bn256 add/mul/pairing, blake2f), with Ethereum's Shanghai behaviour and gas costs (EIP-2565 modexp, EIP-1108 BN254, EIP-152 blake2f). 0x0a (KZG point evaluation) is Cancun and is not registered: a call to it acts like a call to an empty account. `ecrecover` verifies ECDSA, which is not quantum resistant; see D10 in the post-quantum threat model.
- **Block context**: BASEFEE and COINBASE return the block header's base fee and coinbase. BLOCKHASH(n) returns the hash of the block numbered n on the executing block's selected-parent chain, for the 256 numbers below its own. A block's number is its highest parent's plus one, so numbers can skip along that chain: a number with no block on it returns 0, as does any number outside the window. PREVRANDAO is keccak256("IronDAG-prevrandao" || selected parent hash). It is known before the block is mined and a miner can steer it by choosing parents, so contracts must not use it as randomness.
- **Fees**: the sender is charged gas used (after refunds) times the effective gas price, and keeps the rest of the fee. The effective price is the fee over the gas limit, or for a transaction with EIP-1559 fields the lowest of that, `max_fee_per_gas` and base fee plus `max_priority_fee_per_gas`. A `max_fee_per_gas` below the block's base fee makes the transaction invalid. Receipts report `gasUsed` and `effectiveGasPrice`.

### Supported Opcodes

All Shanghai fork opcodes are implemented (block-context values differ, see above), including:

| Opcode | Description |
|--------|-------------|
| PUSH0 | Push zero onto stack (EIP-3855) |
| CREATE2 | Create contract with deterministic address |
| STATICCALL | Static contract call |
| DELEGATECALL | Delegate call |
| REVERT | Revert with reason |
| RETURNDATACOPY | Copy return data |
| RETURNDATASIZE | Get return data size |

### Gas Model

- Base transaction cost: 21,000 gas
- Per-byte data cost: 16 gas (non-zero), 4 gas (zero)
- Contract creation: Additional 32,000 gas
- Storage operations: 20,000 gas (SSTORE)

### Limitations

- No EIP-1559 fee market (uses legacy gas price)
- No blob transactions (EIP-4844)

---

## Using MetaMask

### Connect to DApp

```javascript
// Check if MetaMask is installed
if (typeof window.ethereum !== 'undefined') {
  console.log('MetaMask is installed!');
}

// Request account access
const accounts = await window.ethereum.request({
  method: 'eth_requestAccounts'
});
const account = accounts[0];
```

### Send Transaction

```javascript
const transactionParameters = {
  to: '0xRecipientAddress',
  from: account,
  value: '0x29a2241af62c0000', // 3 IDAG in wei
  gas: '0x5208', // 21000
  gasPrice: '0x4a817c800', // 20 gwei
};

const txHash = await window.ethereum.request({
  method: 'eth_sendTransaction',
  params: [transactionParameters],
});
```

### Deploy Contract via MetaMask

```javascript
// Contract bytecode (from compilation)
const bytecode = '0x608060405234801561001057600080fd5b50...';

// Constructor ABI (if any)
const abi = [
  {
    "inputs": [],
    "name": "get",
    "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}],
    "stateMutability": "view",
    "type": "function"
  },
  {
    "inputs": [{"internalType": "uint256", "name": "x", "type": "uint256"}],
    "name": "set",
    "outputs": [],
    "stateMutability": "nonpayable",
    "type": "function"
  }
];

// Create contract deployment transaction
const deployTx = {
  from: account,
  data: bytecode,
  gas: '0x1d4c0', // 120000
  gasPrice: '0x4a817c800',
};

const txHash = await window.ethereum.request({
  method: 'eth_sendTransaction',
  params: [deployTx],
});
```

---

## Using ethers.js

### Connect to Node

```javascript
const { ethers } = require('ethers');

// Connect to local node
const provider = new ethers.JsonRpcProvider('http://localhost:8546');

// Or with API key
const provider = new ethers.JsonRpcProvider({
  url: 'http://localhost:8546',
  headers: {
    'X-API-Key': 'your-api-key'
  }
});

// Get network info
const network = await provider.getNetwork();
console.log('Chain ID:', network.chainId);
```

### Create Wallet

```javascript
// From private key
const privateKey = '0x...';
const wallet = new ethers.Wallet(privateKey, provider);

// Or generate new
const randomWallet = ethers.Wallet.createRandom();
console.log('Address:', randomWallet.address);
console.log('Private Key:', randomWallet.privateKey);
```

### Check Balance

```javascript
const balance = await provider.getBalance('0xAddress');
console.log('Balance:', ethers.formatEther(balance), 'IDAG');
```

### Send Transaction

```javascript
const tx = await wallet.sendTransaction({
  to: '0xRecipientAddress',
  value: ethers.parseEther('1.0') // 1 IDAG
});

console.log('Transaction hash:', tx.hash);
await tx.wait(); // Wait for confirmation
console.log('Confirmed!');
```

---

## Deploying a Simple Contract

### Example: Storage Contract

**Solidity (Storage.sol):**
```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Storage {
    uint256 private value;
    
    event ValueChanged(uint256 newValue);
    
    function set(uint256 _value) public {
        value = _value;
        emit ValueChanged(_value);
    }
    
    function get() public view returns (uint256) {
        return value;
    }
}
```

### Compile with solc

```bash
# Install solc
npm install -g solc

# Compile
solcjs --bin --abi Storage.sol -o build/
```

### Deploy with ethers.js

```javascript
const { ethers } = require('ethers');
const fs = require('fs');

// Load compiled contract
const bytecode = fs.readFileSync('build/Storage.bin', 'utf8');
const abi = JSON.parse(fs.readFileSync('build/Storage.abi', 'utf8'));

// Connect to provider
const provider = new ethers.JsonRpcProvider('http://localhost:8546');

// Create wallet
const privateKey = '0x...'; // Your private key
const wallet = new ethers.Wallet(privateKey, provider);

// Create contract factory
const factory = new ethers.ContractFactory(abi, bytecode, wallet);

// Deploy
console.log('Deploying contract...');
const contract = await factory.deploy();
await contract.waitForDeployment();

const address = await contract.getAddress();
console.log('Contract deployed to:', address);
```

### Interact with Contract

```javascript
// Connect to deployed contract
const contract = new ethers.Contract(address, abi, wallet);

// Call set function (transaction)
const tx = await contract.set(42);
await tx.wait();
console.log('Value set to 42');

// Call get function (read-only)
const value = await contract.get();
console.log('Stored value:', value.toString());
```

---

## Using Hardhat

### Install Hardhat

```bash
npm install --save-dev hardhat
npx hardhat init
```

### Configure hardhat.config.js

```javascript
require('@nomicfoundation/hardhat-toolbox');

module.exports = {
  solidity: '0.8.19',
  networks: {
    irondag: {
      url: 'http://localhost:8546',
      chainId: 11569,
      accounts: ['0xPrivateKey1', '0xPrivateKey2'],
      gasPrice: 20000000000, // 20 gwei
    },
  },
};
```

### Deploy Script

```javascript
// scripts/deploy.js
const hre = require('hardhat');

async function main() {
  const Storage = await hre.ethers.getContractFactory('Storage');
  const storage = await Storage.deploy();
  await storage.waitForDeployment();
  
  console.log('Storage deployed to:', await storage.getAddress());
}

main().catch(console.error);
```

### Run Deployment

```bash
npx hardhat run scripts/deploy.js --network irondag
```

---

## Using Foundry

### Install Foundry

```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

### Configure foundry.toml

```toml
[profile.default]
src = "src"
out = "out"
libs = ["lib"]

[rpc_endpoints]
irondag = "http://localhost:8546"
```

### Deploy

```bash
# Set private key
export PRIVATE_KEY=0x...

# Deploy
forge create src/Storage.sol:Storage \
  --rpc-url irondag \
  --private-key $PRIVATE_KEY
```

### Interact

```bash
# Call function
cast call <contract_address> "get()" --rpc-url irondag

# Send transaction
cast send <contract_address> "set(uint256)" 42 \
  --rpc-url irondag \
  --private-key $PRIVATE_KEY
```

---

## Contract Verification

Currently, IronDAG does not have an automated contract verification service. To verify:

1. **Publish source code** on the block explorer manually
2. **Provide compiler version** used (e.g., solc 0.8.19)
3. **Include optimization settings**

---

## Common Patterns

### ERC-20 Token

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract MyToken is ERC20 {
    constructor(uint256 initialSupply) ERC20("MyToken", "MTK") {
        _mint(msg.sender, initialSupply);
    }
}
```

Deploy:
```javascript
const MyToken = await ethers.getContractFactory('MyToken');
const token = await MyToken.deploy(ethers.parseEther('1000000'));
await token.waitForDeployment();
```

### Reading Events

```javascript
// Query past events
const filter = contract.filters.ValueChanged();
const events = await contract.queryFilter(filter, -100); // Last 100 blocks

events.forEach(event => {
  console.log('New value:', event.args.newValue.toString());
});

// Listen for new events
contract.on('ValueChanged', (newValue, event) => {
  console.log('Value changed to:', newValue.toString());
});
```

### Gas Estimation

```javascript
// Estimate gas for transaction
const gasEstimate = await contract.set.estimateGas(42);
console.log('Estimated gas:', gasEstimate.toString());

// Send with custom gas limit
const tx = await contract.set(42, { gasLimit: gasEstimate * 120n / 100n });
```

---

## Troubleshooting

### Transaction Stuck Pending

**Check gas price:**
```javascript
const gasPrice = await provider.getGasPrice();
console.log('Current gas price:', gasPrice.toString());
```

**Increase gas price:**
```javascript
const tx = await contract.set(42, { gasPrice: gasPrice * 2n });
```

### Contract Deployment Fails

**Check bytecode:**
```javascript
console.log('Bytecode length:', bytecode.length);
// Should be even number, starts with 0x
```

**Increase gas limit:**
```javascript
const contract = await factory.deploy({ gasLimit: 500000 });
```

### MetaMask Connection Issues

**Reset account:**
1. MetaMask → Settings → Advanced → Reset Account

**Add network again:**
1. Remove existing IronDAG network
2. Re-add with correct Chain ID (11569)

### RPC Errors

**Authentication error:**
```javascript
const provider = new ethers.JsonRpcProvider({
  url: 'http://localhost:8546',
  headers: { 'X-API-Key': 'your-key' }
});
```

**Rate limited:**
- Wait before sending more requests
- Check node rate limit configuration

---

## Best Practices

1. **Always use EIP-155** (chain ID in transactions) for replay protection
2. **Estimate gas** before sending transactions
3. **Handle events** for async operations
4. **Test on local node** before testnet/mainnet
5. **Use try/catch** for error handling
6. **Validate inputs** in your contracts
7. **Use OpenZeppelin** libraries for standard contracts
