//! Block and transaction structures

use crate::types::{derive_eth_address, keccak256, Address, Hash, StreamType};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256}; // Needed for incremental hashing
use tracing::{debug, error};

/// The `hash_version` of every block before Fork 5. Included in the committed header
/// bytes, so each block says which rules it was made under. Nodes refuse any value
/// but the one the block's number requires (`consensus::forks`): a change is a
/// planned fork in code, never a per-node switch.
pub const HASH_VERSION_BLAKE3: u8 = 0x01; // Blake3 (Stream A/C) + Argon2d (Stream B)

/// Domain tag that starts every transaction hash input, so it cannot collide with a
/// block, message or other hash (SEC-05).
pub const TX_HASH_DOMAIN: &[u8; 10] = b"IronDAG-tx";
/// Version of the transaction hash encoding. No height gate: the relaunched chain uses
/// v2 from genesis.
pub const TX_HASH_VERSION: u8 = 0x02;

fn default_hash_version() -> u8 {
    HASH_VERSION_BLAKE3
}

/// Block header
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub parent_hashes: Vec<Hash>,
    pub block_number: u64,
    pub stream_type: StreamType,
    pub difficulty: u64,
    pub timestamp: u64,
    pub nonce: u64, // Proof-of-Work nonce
    /// EIP-1559: Base fee per gas for this block
    /// Used for dynamic fee adjustment based on network congestion
    pub base_fee_per_gas: u128,
    /// Address credited with this block's reward and fee share by every node (D2).
    /// Committed in the proof-of-work hash and the signed header, so a relayer
    /// cannot redirect the payout.
    #[serde(default)]
    pub coinbase: Address,
    /// State commitment. Genesis sets it to the digest of its allocations (D0b), so nodes
    /// with different allocations have different genesis blocks; other blocks leave it zero
    /// until execution produces state roots (D3). Covered by the proof-of-work hash and the
    /// signed header.
    #[serde(default)]
    pub state_root: Hash,
    /// Rules version, committed into the PoW hash. Must be the one the block's
    /// number requires (`consensus::forks::ForkSchedule::rules_version`).
    #[serde(default = "default_hash_version")]
    pub hash_version: u8,
    /// Keccak-256 of the miner's ML-DSA-87 public key (`miner_key_hash_for`). Committed
    /// in the proof-of-work hash and the signed header, so a relayer cannot re-sign the
    /// block with another key. Zero in genesis, which is not signed.
    #[serde(default)]
    pub miner_key_hash: Hash,
    /// The block's work under the Fork 1 rule (`consensus::order::cumulative_work`):
    /// its selected parent's work, plus the own work of every block it merges, plus
    /// its own. Committed so a node can rank a header without its full past. Every
    /// node computes it from the block's past and refuses a block that declares
    /// another value (`Blockchain::expected_cumulative_work`). Covered by the
    /// proof-of-work hash and the signed header.
    #[serde(default)]
    pub cumulative_work: u128,
    /// The miner's ML-DSA-87 signature over `Block::miner_signed_message`. It carries the
    /// public key, whose hash must equal `miner_key_hash`. Required in every
    /// non-genesis block.
    #[serde(default)]
    pub pq_signature: Option<crate::pqc::PqSignature>,
}

impl BlockHeader {
    /// A header with the current time, nonce 0 and no signature.
    ///
    /// `cumulative_work` starts as the block's own work, which is all of it for a
    /// block with no parents (genesis). A block with parents must commit the work
    /// its parents give: `Blockchain::expected_cumulative_work`.
    pub fn new(
        parent_hashes: Vec<Hash>,
        block_number: u64,
        stream_type: StreamType,
        difficulty: u64,
        base_fee_per_gas: u128,
    ) -> Self {
        Self {
            parent_hashes,
            block_number,
            stream_type,
            difficulty,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            nonce: 0, // Initialize nonce to 0
            base_fee_per_gas,
            coinbase: Address::default(),
            state_root: Hash::default(),
            hash_version: HASH_VERSION_BLAKE3,
            miner_key_hash: Hash::default(),
            cumulative_work: crate::consensus::order::own_work(stream_type, difficulty),
            pq_signature: None,
        }
    }

    /// Create header with nonce (for PoW mining). `cumulative_work` as in `new`.
    pub fn with_nonce(
        parent_hashes: Vec<Hash>,
        block_number: u64,
        stream_type: StreamType,
        difficulty: u64,
        nonce: u64,
        base_fee_per_gas: u128,
    ) -> Self {
        Self {
            parent_hashes,
            block_number,
            stream_type,
            difficulty,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            nonce,
            base_fee_per_gas,
            coinbase: Address::default(),
            state_root: Hash::default(),
            hash_version: HASH_VERSION_BLAKE3,
            miner_key_hash: Hash::default(),
            cumulative_work: crate::consensus::order::own_work(stream_type, difficulty),
            pq_signature: None,
        }
    }

    /// Calculate header hash (for headers-first sync)
    /// This is a partial hash that doesn't include transactions
    /// The full block hash includes transactions
    pub fn calculate_header_hash(&self) -> Hash {
        let mut hasher = Keccak256::new();
        for parent in &self.parent_hashes {
            hasher.update(parent);
        }
        hasher.update(&self.block_number.to_le_bytes());
        hasher.update(&self.stream_type.to_bytes());
        hasher.update(&self.difficulty.to_le_bytes());
        hasher.update(&self.timestamp.to_le_bytes());
        hasher.update(&self.nonce.to_le_bytes());
        hasher.update(&self.base_fee_per_gas.to_le_bytes());
        hasher.update(&self.coinbase.0);
        hasher.update(&self.state_root);
        hasher.update(&[self.hash_version]);
        hasher.update(&self.miner_key_hash);
        hasher.update(&self.cumulative_work.to_le_bytes());
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        Hash(hash)
    }

    /// The hash a miner of this header commits to: Keccak-256 of its public key.
    pub fn miner_key_hash_for(public_key: &[u8]) -> Hash {
        keccak256(public_key)
    }

    /// Calculate signing hash for PQ signature
    /// This excludes the pq_signature field, which carries the signature itself.
    /// Used when signing/verifying the block header with ML-DSA-87
    pub fn calculate_signing_hash(&self) -> Hash {
        let mut hasher = Keccak256::new();
        for parent in &self.parent_hashes {
            hasher.update(parent);
        }
        hasher.update(&self.block_number.to_le_bytes());
        hasher.update(&self.stream_type.to_bytes());
        hasher.update(&self.difficulty.to_le_bytes());
        hasher.update(&self.timestamp.to_le_bytes());
        hasher.update(&self.nonce.to_le_bytes());
        hasher.update(&self.base_fee_per_gas.to_le_bytes());
        hasher.update(&self.coinbase.0);
        hasher.update(&self.state_root);
        hasher.update(&self.miner_key_hash);
        hasher.update(&self.cumulative_work.to_le_bytes());
        // Note: pq_signature is intentionally excluded
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        Hash(hash)
    }
}

/// Classical transaction signature (64 bytes for Ed25519). Consensus refuses
/// transactions authorized only by it; see `Transaction::verify_signature_for_consensus`.
/// Using Vec<u8> for serde compatibility
pub type TransactionSignature = Vec<u8>;

/// Classical public key (32 bytes for Ed25519).
/// Using Vec<u8> for serde compatibility
pub type PublicKey = Vec<u8>;

/// ECDSA signature components. Consensus refuses transactions authorized only by
/// ECDSA; the code remains for tests and tooling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EcdsaSignature {
    /// r component (32 bytes)
    pub r: [u8; 32],
    /// s component (32 bytes)
    pub s: [u8; 32],
    /// v component (recovery ID + EIP-155 chain_id encoding)
    /// Legacy: 27 or 28
    /// EIP-155: chain_id * 2 + 35 + recovery_id (0 or 1)
    /// IMPORTANT: Store ORIGINAL v value, not normalized recovery_id
    pub v: u64,
}

/// Transaction
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transaction {
    pub from: Address,
    pub to: Address,
    pub value: u128,
    pub fee: u128,
    pub nonce: u64,
    pub data: Vec<u8>,
    pub gas_limit: u64,
    pub hash: Hash,
    /// EIP-1559: Maximum fee per gas (inclusive of base fee + priority fee)
    /// If None, this is a legacy transaction using simple fee field
    pub max_fee_per_gas: Option<u128>,
    /// EIP-1559: Maximum priority fee per gas (tip to miner)
    /// If None, this is a legacy transaction
    pub max_priority_fee_per_gas: Option<u128>,
    /// Classical signature: Ed25519 (64 bytes) or ECDSA (65 bytes: r[32] + s[32] + v[1]).
    /// Consensus refuses a transaction that has only this (test builds can allow it).
    /// Empty for PQ transactions; all zero for the unsigned genesis system transaction.
    pub signature: TransactionSignature,
    /// Classical public key: Ed25519 (32 bytes) or ECDSA (64 bytes uncompressed, or
    /// 33 compressed). Empty for PQ transactions and the unsigned genesis transaction.
    pub public_key: PublicKey,
    /// Post-quantum signature (ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-192s or SQIsign level III).
    /// Consensus requires it on every signed transaction.
    pub pq_signature: Option<crate::pqc::PqSignature>,
    /// ECDSA/secp256k1 signature components. Refused by consensus like `signature`.
    pub ecdsa_signature: Option<EcdsaSignature>,
    /// EIP-155 Chain ID (for replay protection)
    /// If Some, this transaction is protected by EIP-155 replay protection
    /// The chain ID is included in the signing hash calculation
    pub chain_id: Option<u64>,
    /// Time-locked transaction: Execute at this block number (0 = immediate)
    /// If set, transaction will only be processed when current block >= execute_at_block
    pub execute_at_block: Option<u64>,
    /// Time-locked transaction: Execute at this Unix timestamp (0 = immediate)
    /// If set, transaction will only be processed when block timestamp >= execute_at_timestamp
    pub execute_at_timestamp: Option<u64>,
    /// Multi-signature support (for contract wallets)
    /// If present, this transaction requires multiple signatures
    /// Format: Vec<(signer_address, signature_bytes, public_key_bytes)>
    pub multisig_signatures: Option<Vec<(Address, Vec<u8>, Vec<u8>)>>,
}

impl Transaction {
    pub fn new<F: Into<Address>, T: Into<Address>>(
        from: F,
        to: T,
        value: u128,
        fee: u128,
        nonce: u64,
    ) -> Self {
        let from = from.into();
        let to = to.into();
        let mut tx = Self {
            from,
            to,
            value,
            fee,
            nonce,
            data: Vec::new(),
            gas_limit: 21_000,
            hash: Hash::zero(),
            max_fee_per_gas: None,          // Legacy transaction by default
            max_priority_fee_per_gas: None, // Legacy transaction by default
            signature: vec![0; 64],         // Unsigned - must be signed before use
            public_key: vec![],             // No public key for unsigned transactions
            pq_signature: None,             // No PQ signature initially
            ecdsa_signature: None,          // No ECDSA signature initially
            chain_id: None,                 // No chain ID (legacy transaction)
            execute_at_block: None,         // Immediate execution
            execute_at_timestamp: None,     // Immediate execution
            multisig_signatures: None,      // No multi-sig initially
        };
        tx.hash = tx.calculate_hash();
        tx
    }

    pub fn with_data<F: Into<Address>, T: Into<Address>>(
        from: F,
        to: T,
        value: u128,
        fee: u128,
        nonce: u64,
        data: Vec<u8>,
        gas_limit: u64,
    ) -> Self {
        let from = from.into();
        let to = to.into();
        let mut tx = Self {
            from,
            to,
            value,
            fee,
            nonce,
            data,
            gas_limit,
            hash: Hash::zero(),
            max_fee_per_gas: None,          // Legacy transaction by default
            max_priority_fee_per_gas: None, // Legacy transaction by default
            signature: vec![0; 64],         // Unsigned - must be signed before use
            public_key: vec![],             // No public key for unsigned transactions
            pq_signature: None,             // No PQ signature initially
            ecdsa_signature: None,          // No ECDSA signature initially
            chain_id: None,                 // No chain ID (legacy transaction)
            execute_at_block: None,         // Immediate execution
            execute_at_timestamp: None,     // Immediate execution
            multisig_signatures: None,      // No multi-sig initially
        };
        tx.hash = tx.calculate_hash();
        tx
    }

    /// Sign a transaction with Ed25519
    ///
    /// # Arguments
    /// * `secret_key` - 32-byte Ed25519 secret key
    ///
    /// # Returns
    /// The transaction with signature and public key set
    pub fn sign(mut self, secret_key: &[u8; 32]) -> Self {
        use ed25519_dalek::{Signer, SigningKey};

        // Create signing key from bytes
        let signing_key = SigningKey::from_bytes(secret_key);

        // Get the public key (verifying key)
        let verifying_key = signing_key.verifying_key();
        let public_key_bytes: [u8; 32] = verifying_key.to_bytes();

        // Store public key
        self.public_key = public_key_bytes.to_vec();

        // Sign the transaction hash (before signature is added)
        let message = &self.hash;
        let signature = signing_key.sign(message);

        // Store signature
        self.signature = signature.to_bytes().into();

        // Note: We don't recalculate hash after signing because the hash
        // should be calculated before signing (signature signs the hash)

        self
    }

    /// Set the chain ID for EIP-155 replay protection and recalculate hash
    ///
    /// # Arguments
    /// * `chain_id` - The chain ID to set
    ///
    /// # Returns
    /// The transaction with chain_id set and hash recalculated
    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = Some(chain_id);
        self.hash = self.calculate_hash();
        self
    }

    /// Sign a transaction with a PQ account
    ///
    /// Returns an error if PQ signing fails (e.g., for unimplemented signature schemes).
    pub fn sign_pq(mut self, pq_account: &crate::pqc::PqAccount) -> Result<Self, String> {
        let signature = pq_account.sign(crate::pqc::SignaturePurpose::Transaction, &self.hash)?;
        self.pq_signature = Some(signature);
        // Clear Ed25519 fields for PQ transactions
        self.signature = vec![];
        self.public_key = vec![];
        Ok(self)
    }

    /// Whether a classical signature field is filled beside a post-quantum signature.
    /// Nothing reads such a field, the transaction hash does not cover it and it pays
    /// no gas. Signing leaves them empty (`sign_pq`).
    pub fn has_unused_signature_fields(&self) -> bool {
        self.pq_signature.is_some()
            && !(self.signature.is_empty()
                && self.public_key.is_empty()
                && self.ecdsa_signature.is_none())
    }

    /// Verify transaction signature
    ///
    /// # Arguments
    /// * `block_height` - The block height at which the transaction is being verified (for genesis check)
    ///
    /// # Returns
    /// `true` if signature is valid, `false` otherwise
    ///
    /// Consensus accepts:
    /// 1. Post-quantum signatures (ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-192s, SQIsign level III)
    /// 2. The unsigned system transaction at genesis (block 0, from = zero address)
    ///
    /// ECDSA and Ed25519 signatures are refused unless `allow_classical` is true,
    /// which only test builds can set (`Blockchain::set_allow_classical_signatures`).
    pub fn verify_signature_for_consensus(
        &self,
        block_height: u64,
        allow_classical: bool,
    ) -> Result<bool, String> {
        if self.pq_signature.is_none() && !allow_classical {
            // Only the unsigned genesis system transaction may lack a PQ signature;
            // verify_signature enforces the genesis-height rule for it.
            let is_unsigned_system = self.from.is_zero()
                && self.ecdsa_signature.is_none()
                && self.signature.iter().all(|&b| b == 0)
                && self.public_key.is_empty();
            if !is_unsigned_system {
                return Ok(false);
            }
        }
        self.verify_signature(block_height)
    }

    /// Cryptographic signature check for any supported scheme.
    ///
    /// This does not apply the consensus signature rule; block and mempool validation
    /// must call `verify_signature_for_consensus`, which rejects ECDSA and Ed25519
    /// unless a test or dev chain explicitly allows them.
    pub fn verify_signature(&self, block_height: u64) -> Result<bool, String> {
        debug!("Starting verification: from={}, has_pq={}, has_ecdsa={}, chain_id={:?}, block_height={}",
            hex::encode(self.from), self.pq_signature.is_some(), self.ecdsa_signature.is_some(), self.chain_id, block_height);

        // Check for PQ signature first
        if let Some(ref pq_sig) = self.pq_signature {
            debug!("Using PQ signature");
            // The signing key must own the sender address, otherwise anyone could
            // sign with a fresh key and spend from any account.
            if pq_sig.signer_address() != self.from {
                return Ok(false);
            }
            return Ok(crate::pqc::PqAccount::verify_signature(
                crate::pqc::SignaturePurpose::Transaction,
                &self.hash,
                pq_sig,
            ));
        }

        // Check for ECDSA signature (Ethereum/Metamask compatibility)
        if let Some(ref ecdsa_sig) = self.ecdsa_signature {
            debug!(
                "Using ECDSA signature: v={}, r={}, s={}",
                ecdsa_sig.v,
                hex::encode(&ecdsa_sig.r[..8]),
                hex::encode(&ecdsa_sig.s[..8])
            );
            return Ok(self.verify_ecdsa_signature(ecdsa_sig));
        }

        debug!("Falling back to Ed25519 verification");

        // Fall back to Ed25519 verification
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        // Allow unsigned transactions only if from address is zero (system/genesis)
        // SEC-014: System transactions are only valid at genesis (block_height == 0)
        let is_zero_address = self.from.is_zero();
        let has_signature = !(self.signature.is_empty() || self.signature.iter().all(|&b| b == 0));

        if is_zero_address && !has_signature && self.public_key.is_empty() {
            if block_height == 0 {
                return Ok(true); // System transaction valid at genesis
            } else {
                return Err("system transactions only valid at genesis".to_string());
            }
        }

        // Must have both signature and public key for signed transactions
        if self.signature.len() != 64 {
            return Ok(false);
        }

        if self.public_key.len() != 32 {
            return Ok(false);
        }

        // Parse public key
        let pub_key_bytes: [u8; 32] = match self.public_key.as_slice().try_into() {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };

        let verifying_key = match VerifyingKey::from_bytes(&pub_key_bytes) {
            Ok(key) => key,
            Err(_) => return Ok(false),
        };

        // Parse signature
        let sig_bytes: [u8; 64] = match self.signature.as_slice().try_into() {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };

        let signature = match Signature::try_from(&sig_bytes[..]) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };

        // Verify signature against transaction hash
        match verifying_key.verify(&self.hash, &signature) {
            Ok(_) => {
                // Optional: Verify that address matches public key hash
                // This ensures the address was derived from the public key
                // For now, we'll do a simple check: address should be last 20 bytes of Keccak256(public_key)
                let derived_address = derive_eth_address(&pub_key_bytes);

                // Verify address matches (or allow if not enforced for backward compatibility)
                // For now, we'll verify it matches
                Ok(derived_address == self.from)
            }
            Err(_) => Ok(false),
        }
    }

    /// Recover sender address from ECDSA signature (Ethereum/Metamask compatibility)
    /// Returns Some(address) if recovery succeeds, None otherwise
    pub fn recover_ecdsa_address(&self, ecdsa_sig: &EcdsaSignature) -> Option<Address> {
        use alloy_rlp::{BytesMut, Encodable};
        use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey};

        // Extract chain ID and recovery ID from v
        let (chain_id, recovery_id) = if ecdsa_sig.v >= 35 {
            // EIP-155 format: v = chain_id * 2 + 35 + recovery_id
            let chain_id = ((ecdsa_sig.v - 35) / 2) as u64;
            let rec_id = ((ecdsa_sig.v - 35) % 2) as u8;
            (Some(chain_id), rec_id)
        } else if ecdsa_sig.v >= 27 {
            // Legacy format: v = 27 or 28
            let rec_id = (ecdsa_sig.v - 27) as u8;
            (None, rec_id)
        } else {
            // Direct recovery ID
            (None, ecdsa_sig.v as u8)
        };

        let recovery_id = RecoveryId::try_from(recovery_id).ok()?;

        // EIP-155 signing hash. The chain ID must be set on the transaction, and a
        // chain ID encoded in `v` must match it (audit SEC-12).
        let cid = self.chain_id?;
        if chain_id.is_some_and(|c| c != cid) {
            return None;
        }
        let message_hash = {
            let mut buf = BytesMut::new();
            self.nonce.encode(&mut buf);
            let gas_price = self.fee.checked_div(self.gas_limit as u128).unwrap_or(0);
            gas_price.encode(&mut buf);
            self.gas_limit.encode(&mut buf);
            if self.to.is_zero() {
                // Empty data for contract creation
                let empty: &[u8] = &[];
                empty.encode(&mut buf);
            } else {
                self.to.as_ref().encode(&mut buf);
            }
            self.value.encode(&mut buf);
            self.data.encode(&mut buf);
            cid.encode(&mut buf);
            0u8.encode(&mut buf);
            0u8.encode(&mut buf);

            keccak256(&buf[..])
        };

        // Create signature from r and s
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&ecdsa_sig.r);
        sig_bytes[32..].copy_from_slice(&ecdsa_sig.s);

        let signature = K256Signature::try_from(&sig_bytes[..]).ok()?;

        // Recover verifying key (public key) from the prehashed message
        let verifying_key =
            VerifyingKey::recover_from_prehash(&message_hash.0, &signature, recovery_id).ok()?;

        // Get uncompressed public key (65 bytes: 0x04 + x[32] + y[32])
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();

        // Skip the 0x04 prefix (uncompressed format indicator)
        let pub_key = if public_key_bytes.len() == 65 && public_key_bytes[0] == 0x04 {
            &public_key_bytes[1..]
        } else {
            return None;
        };

        // Derive address from public key (Ethereum style: Keccak256(pub_key)[12:32])
        let derived_address = derive_eth_address(pub_key);

        Some(derived_address)
    }

    /// Verify ECDSA signature (Ethereum/Metamask compatibility)
    ///
    /// Recovers public key from signature (r, s, v) and verifies it matches the from address
    fn verify_ecdsa_signature(&self, ecdsa_sig: &EcdsaSignature) -> bool {
        use alloy_rlp::{BytesMut, Encodable};
        use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey};

        debug!(
            "Transaction: from={}, nonce={}, chain_id={:?}, v={}",
            hex::encode(self.from),
            self.nonce,
            self.chain_id,
            ecdsa_sig.v
        );

        // Extract chain ID and recovery ID from v
        let (chain_id, recovery_id) = if ecdsa_sig.v >= 35 {
            // EIP-155 format: v = chain_id * 2 + 35 + recovery_id
            let chain_id = ((ecdsa_sig.v - 35) / 2) as u64;
            let rec_id = ((ecdsa_sig.v - 35) % 2) as u8;
            debug!(
                "EIP-155: v={}, extracted_chain_id={}, rec_id={}",
                ecdsa_sig.v, chain_id, rec_id
            );
            (Some(chain_id), rec_id)
        } else if ecdsa_sig.v >= 27 {
            // Legacy format: v = 27 or 28
            let rec_id = (ecdsa_sig.v - 27) as u8;
            debug!("Legacy: v={}, rec_id={}", ecdsa_sig.v, rec_id);
            (None, rec_id)
        } else {
            // Direct recovery ID
            debug!("Direct: v={}", ecdsa_sig.v);
            (None, ecdsa_sig.v as u8)
        };

        let recovery_id = match RecoveryId::try_from(recovery_id) {
            Ok(rid) => rid,
            Err(_) => {
                error!("Invalid recovery_id: {}", recovery_id);
                return false;
            }
        };

        // EIP-155 signing hash: RLP([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]).
        // The transaction must carry its chain ID: a signature without one could be
        // replayed on any chain (audit SEC-12). A chain ID encoded in `v` must match.
        let Some(cid) = self.chain_id else {
            debug!("ECDSA signature refused: the transaction has no chain ID");
            return false;
        };
        if chain_id.is_some_and(|c| c != cid) {
            debug!(
                "ECDSA signature refused: v encodes chain ID {:?}, the transaction has {}",
                chain_id, cid
            );
            return false;
        }
        let message_hash = {
            let mut buf = BytesMut::new();
            self.nonce.encode(&mut buf);
            // gasPrice = fee / gas_limit
            let gas_price = self.fee.checked_div(self.gas_limit as u128).unwrap_or(0);
            gas_price.encode(&mut buf);
            self.gas_limit.encode(&mut buf);
            // to address
            if self.to.is_zero() {
                // Empty data for contract creation
                let empty: &[u8] = &[];
                empty.encode(&mut buf);
            } else {
                self.to.as_ref().encode(&mut buf);
            }
            self.value.encode(&mut buf);
            self.data.encode(&mut buf);
            cid.encode(&mut buf); // chain_id
            0u8.encode(&mut buf); // 0
            0u8.encode(&mut buf); // 0

            keccak256(&buf[..])
        };

        // Create signature from r and s
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&ecdsa_sig.r);
        sig_bytes[32..].copy_from_slice(&ecdsa_sig.s);

        // Convert to k256 signature format
        let signature = match K256Signature::try_from(&sig_bytes[..]) {
            Ok(sig) => sig,
            Err(_) => {
                return false;
            }
        };

        // Recover verifying key (public key) from the prehashed message
        // message_hash is already keccak256 hash, pass as slice
        let verifying_key =
            match VerifyingKey::recover_from_prehash(&message_hash.0, &signature, recovery_id) {
                Ok(key) => key,
                Err(_) => {
                    return false;
                }
            };

        // Get uncompressed public key (65 bytes: 0x04 + x[32] + y[32])
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();

        // Skip the 0x04 prefix (uncompressed format indicator)
        let pub_key = if public_key_bytes.len() == 65 && public_key_bytes[0] == 0x04 {
            &public_key_bytes[1..]
        } else {
            return false;
        };

        // Derive address from public key (Ethereum style: Keccak256(pub_key)[12:32])
        let derived_address = derive_eth_address(pub_key);

        // Verify address matches
        derived_address == self.from
    }

    /// Create a time-locked transaction that executes at a specific block
    pub fn with_execute_at_block(mut self, block_number: u64) -> Self {
        self.execute_at_block = Some(block_number);
        self.hash = self.calculate_hash();
        self
    }

    /// Create a time-locked transaction that executes at a specific timestamp
    pub fn with_execute_at_timestamp(mut self, timestamp: u64) -> Self {
        self.execute_at_timestamp = Some(timestamp);
        self.hash = self.calculate_hash();
        self
    }

    /// Add multi-signature support to transaction
    pub fn with_multisig_signatures(
        mut self,
        signatures: Vec<(Address, Vec<u8>, Vec<u8>)>,
    ) -> Self {
        self.multisig_signatures = Some(signatures);
        self.hash = self.calculate_hash();
        self
    }

    /// Check if transaction is ready to execute (time-lock check)
    pub fn is_ready_to_execute(&self, current_block: u64, current_timestamp: u64) -> bool {
        if let Some(block) = self.execute_at_block {
            if current_block < block {
                return false;
            }
        }
        if let Some(timestamp) = self.execute_at_timestamp {
            if current_timestamp < timestamp {
                return false;
            }
        }
        true
    }

    /// The bytes the transaction hash commits to: encoding v2 (SEC-05).
    ///
    /// A domain tag and version byte, then every field at a fixed width, `data` with its
    /// length in front, and a flag byte that says which optional fields follow. Every
    /// field boundary comes from the encoding alone, so two different transactions never
    /// share an input. All integers are little-endian. A missing chain ID encodes as 0,
    /// which consensus refuses anyway. Signatures and `multisig_signatures`
    /// are not included: the signature signs this hash.
    ///
    /// ```text
    /// "IronDAG-tx" || 0x02 || chain_id u64 || from || to || value u128 || fee u128
    ///   || nonce u64 || gas_limit u64 || data_len u32 || data || flags u8
    ///   || [max_fee_per_gas u128]          flag bit 0
    ///   || [max_priority_fee_per_gas u128] flag bit 1
    ///   || [execute_at_block u64]          flag bit 2
    ///   || [execute_at_timestamp u64]      flag bit 3
    /// ```
    ///
    /// Flag bit 4 once marked a gas sponsor's address; sponsorship was removed in
    /// network era 4 and bits 4 to 7 are always 0.
    pub fn hash_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112 + self.data.len() + 56);
        out.extend_from_slice(TX_HASH_DOMAIN);
        out.push(TX_HASH_VERSION);
        out.extend_from_slice(&self.chain_id.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.from.0);
        out.extend_from_slice(&self.to.0);
        out.extend_from_slice(&self.value.to_le_bytes());
        out.extend_from_slice(&self.fee.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.gas_limit.to_le_bytes());
        // Data is capped at 128 KiB long before it could overflow a u32.
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        let flags = u8::from(self.max_fee_per_gas.is_some())
            | u8::from(self.max_priority_fee_per_gas.is_some()) << 1
            | u8::from(self.execute_at_block.is_some()) << 2
            | u8::from(self.execute_at_timestamp.is_some()) << 3;
        out.push(flags);
        if let Some(v) = self.max_fee_per_gas {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(v) = self.max_priority_fee_per_gas {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(v) = self.execute_at_block {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(v) = self.execute_at_timestamp {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Transaction hash: Keccak-256 of [`Self::hash_input`].
    ///
    /// Always recomputed from the fields, never a stored value (SEC-007).
    pub fn calculate_hash(&self) -> Hash {
        Hash(Keccak256::digest(self.hash_input()).into())
    }

    /// Hash of the transaction's witness: every byte the transaction hash leaves out.
    /// Blocks commit to it through `pow::transactions_commitment` (Fork 3).
    ///
    /// Each variable field has its length in front and each optional one a presence
    /// byte, so two different witnesses never share an input. Integers are
    /// little-endian.
    ///
    /// ```text
    /// "IronDAG-witness-v1" || len u32 || signature || len u32 || public_key
    ///   || 0 | 1 || [account type u8 || len u32 || signature || len u32 || public key]
    ///   || 0 | 1 || [r 32 || s 32 || v u64]                               (ECDSA)
    ///   || 0 | 1 || [count u32 || (signer 20 || len u32 || sig || len u32 || key)*]
    /// ```
    pub fn witness_hash(&self) -> Hash {
        fn bytes(hasher: &mut Keccak256, data: &[u8]) {
            // Every field is far below 4 GiB: transactions are size-capped long before.
            hasher.update((data.len() as u32).to_le_bytes());
            hasher.update(data);
        }
        let mut hasher = Keccak256::new();
        hasher.update(b"IronDAG-witness-v1");
        bytes(&mut hasher, &self.signature);
        bytes(&mut hasher, &self.public_key);
        match &self.pq_signature {
            Some(pq) => {
                let account_type = match pq.account_type {
                    crate::pqc::PqAccountType::Dilithium3 => 0u8,
                    crate::pqc::PqAccountType::SphincsPlus => 1,
                    crate::pqc::PqAccountType::Ed25519 => 2,
                    crate::pqc::PqAccountType::SqiSign3 => 3,
                    crate::pqc::PqAccountType::MlDsa87 => 4,
                };
                hasher.update([1u8, account_type]);
                bytes(&mut hasher, &pq.signature);
                bytes(&mut hasher, &pq.public_key);
            }
            None => hasher.update([0u8]),
        }
        match &self.ecdsa_signature {
            Some(sig) => {
                hasher.update([1u8]);
                hasher.update(sig.r);
                hasher.update(sig.s);
                hasher.update(sig.v.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        match &self.multisig_signatures {
            Some(signers) => {
                hasher.update([1u8]);
                hasher.update((signers.len() as u32).to_le_bytes());
                for (signer, sig, key) in signers {
                    hasher.update(signer.0);
                    bytes(&mut hasher, sig);
                    bytes(&mut hasher, key);
                }
            }
            None => hasher.update([0u8]),
        }
        Hash(hasher.finalize().into())
    }

    /// Derive address from public key (Ethereum-style: Keccak256(public_key)[12:32])
    pub fn derive_address_from_public_key(public_key: &[u8; 32]) -> Address {
        derive_eth_address(public_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encoding v2 against vectors made by an independent reference (Python, from the
    /// SEC-05 spec): each input must match byte for byte, and each hash must match.
    #[test]
    fn test_tx_hash_v2_vectors() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("testdata/tx_hash_v2_vectors.json")).unwrap();
        let addr = |v: &serde_json::Value| -> Address {
            let b: [u8; 20] = hex::decode(v.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            Address(b)
        };
        let int = |v: &serde_json::Value| v.as_u64().unwrap();
        let vectors = fixture["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 10);
        for v in vectors {
            let t = &v["tx"];
            let mut tx = Transaction::new(
                addr(&t["from"]),
                addr(&t["to"]),
                u128::from(int(&t["value"])),
                u128::from(int(&t["fee"])),
                int(&t["nonce"]),
            );
            tx.chain_id = Some(int(&t["chain_id"]));
            tx.gas_limit = int(&t["gas_limit"]);
            tx.data = match t.get("data") {
                Some(d) => hex::decode(d.as_str().unwrap()).unwrap(),
                None => vec![int(&t["data_fill"]) as u8; int(&t["data_len"]) as usize],
            };
            tx.max_fee_per_gas = t.get("max_fee_per_gas").map(|v| u128::from(int(v)));
            tx.max_priority_fee_per_gas = t
                .get("max_priority_fee_per_gas")
                .map(|v| u128::from(int(v)));
            tx.execute_at_block = t.get("execute_at_block").map(int);
            tx.execute_at_timestamp = t.get("execute_at_timestamp").map(int);

            let name = v["name"].as_str().unwrap();
            let input = tx.hash_input();
            assert_eq!(input.len() as u64, int(&v["input_len"]), "{}", name);
            if let Some(expected) = v.get("hash_input") {
                assert_eq!(hex::encode(&input), expected.as_str().unwrap(), "{}", name);
            }
            assert_eq!(
                hex::encode(tx.calculate_hash().0),
                v["hash"].as_str().unwrap(),
                "{}",
                name
            );
        }
    }

    #[test]
    fn test_ecdsa_signature_recovery() {
        use alloy_rlp::{BytesMut, Encodable};
        use k256::ecdsa::{SigningKey, VerifyingKey};
        use rand_core::OsRng;
        use sha3::{Digest, Keccak256};

        // Create a test key pair
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);

        // Derive address from public key
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();
        let pub_key = &public_key_bytes[1..]; // Skip 0x04 prefix

        let test_address = derive_eth_address(pub_key);

        // Create a test transaction
        let mut tx = Transaction::new(
            test_address,
            [0x02; 20],
            1_000_000_000_000_000_000, // 1 IDAG
            0,
            0,
        );

        // Sign legacy Ethereum RLP payload with ECDSA
        let mut buf = BytesMut::new();
        tx.nonce.encode(&mut buf);
        let gas_price = if tx.gas_limit > 0 {
            tx.fee / (tx.gas_limit as u128)
        } else {
            0
        };
        gas_price.encode(&mut buf);
        tx.gas_limit.encode(&mut buf);
        tx.to.as_ref().encode(&mut buf);
        tx.value.encode(&mut buf);
        tx.data.encode(&mut buf);

        let mut message_digest = Keccak256::new();
        message_digest.update(&buf[..]);
        let (signature, recovery_id) = signing_key
            .sign_digest_recoverable(message_digest.clone())
            .expect("Failed to sign");

        // Extract r, s from signature
        let sig_bytes = signature.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig_bytes[..32]);
        s.copy_from_slice(&sig_bytes[32..]);

        // Create ECDSA signature (v = recovery_id + 27 for legacy format)
        let v = (recovery_id.to_byte() + 27) as u64;
        let ecdsa_sig = EcdsaSignature { r, s, v };

        // Set ECDSA signature in transaction
        tx.ecdsa_signature = Some(ecdsa_sig.clone());

        // A legacy signature without a chain ID could be replayed on any chain, so
        // it is refused (audit SEC-12), and no sender can be recovered from it.
        assert!(
            !tx.verify_signature(1).unwrap(),
            "an ECDSA signature without a chain ID is refused"
        );
        assert_eq!(tx.recover_ecdsa_address(&ecdsa_sig), None);

        // Test with wrong address (should fail)
        let mut tx_wrong = tx.clone();
        tx_wrong.from = [0xFF; 20].into();
        assert!(
            !tx_wrong.verify_signature(1).unwrap(),
            "ECDSA signature verification should fail with wrong address"
        );
    }

    /// Test 1: Verify valid ECDSA signature returns Ok(true)
    #[test]
    fn test_verify_ecdsa_valid_signature() {
        use alloy_rlp::{BytesMut, Encodable};
        use k256::ecdsa::{SigningKey, VerifyingKey};
        use rand_core::OsRng;
        use sha3::{Digest, Keccak256};

        // Create a test key pair
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);

        // Derive address from public key
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();
        let pub_key = &public_key_bytes[1..]; // Skip 0x04 prefix

        let mut hasher = Keccak256::new();
        hasher.update(pub_key);
        let hash = hasher.finalize();
        let mut test_address = Address([0u8; 20]);
        test_address.0.copy_from_slice(&hash[12..32]);

        // Create a test transaction with chain_id for EIP-155
        let chain_id: u64 = 1337;
        let mut tx = Transaction::new(
            test_address,
            [0x02; 20],
            1_000_000_000_000_000_000, // 1 IDAG
            21_000,                    // fee
            0,
        );
        tx.chain_id = Some(chain_id);
        tx.hash = tx.calculate_hash();

        // Sign with EIP-155 format: RLP([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0])
        let mut buf = BytesMut::new();
        tx.nonce.encode(&mut buf);
        let gas_price = if tx.gas_limit > 0 {
            tx.fee / (tx.gas_limit as u128)
        } else {
            0
        };
        gas_price.encode(&mut buf);
        tx.gas_limit.encode(&mut buf);
        tx.to.as_ref().encode(&mut buf);
        tx.value.encode(&mut buf);
        tx.data.encode(&mut buf);
        chain_id.encode(&mut buf);
        0u8.encode(&mut buf);
        0u8.encode(&mut buf);

        let mut message_digest = Keccak256::new();
        message_digest.update(&buf[..]);
        let (signature, recovery_id) = signing_key
            .sign_digest_recoverable(message_digest.clone())
            .expect("Failed to sign");

        // Extract r, s from signature
        let sig_bytes = signature.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig_bytes[..32]);
        s.copy_from_slice(&sig_bytes[32..]);

        // EIP-155: v = chain_id * 2 + 35 + recovery_id
        let v = chain_id * 2 + 35 + recovery_id.to_byte() as u64;
        let ecdsa_sig = EcdsaSignature { r, s, v };

        // Set ECDSA signature in transaction
        tx.ecdsa_signature = Some(ecdsa_sig);

        // Verify signature at block 1 (non-genesis)
        let result = tx.verify_signature(1);
        assert!(result.is_ok(), "verify_signature should return Ok");
        assert!(
            result.unwrap(),
            "Valid ECDSA signature should verify to true"
        );
    }

    /// Test 2: Tampered ECDSA signature returns Ok(false) or Err(...)
    #[test]
    fn test_verify_ecdsa_tampered_signature() {
        use alloy_rlp::{BytesMut, Encodable};
        use k256::ecdsa::{SigningKey, VerifyingKey};
        use rand_core::OsRng;
        use sha3::{Digest, Keccak256};

        // Create a test key pair
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);

        // Derive address from public key
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();
        let pub_key = &public_key_bytes[1..];

        let test_address = derive_eth_address(pub_key);

        // Create a test transaction with a chain ID (EIP-155; SEC-12 refuses none)
        let chain_id: u64 = 1337;
        let mut tx = Transaction::new(
            test_address,
            [0x02; 20],
            1_000_000_000_000_000_000,
            21_000,
            0,
        );
        tx.chain_id = Some(chain_id);
        tx.hash = tx.calculate_hash();

        // Sign EIP-155 format
        let mut buf = BytesMut::new();
        tx.nonce.encode(&mut buf);
        let gas_price = if tx.gas_limit > 0 {
            tx.fee / (tx.gas_limit as u128)
        } else {
            0
        };
        gas_price.encode(&mut buf);
        tx.gas_limit.encode(&mut buf);
        tx.to.as_ref().encode(&mut buf);
        tx.value.encode(&mut buf);
        tx.data.encode(&mut buf);
        chain_id.encode(&mut buf);
        0u8.encode(&mut buf);
        0u8.encode(&mut buf);

        let mut message_digest = Keccak256::new();
        message_digest.update(&buf[..]);
        let (signature, recovery_id) = signing_key
            .sign_digest_recoverable(message_digest.clone())
            .expect("Failed to sign");

        let sig_bytes = signature.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig_bytes[..32]);
        s.copy_from_slice(&sig_bytes[32..]);

        // EIP-155: v = chain_id * 2 + 35 + recovery_id
        let v = chain_id * 2 + 35 + recovery_id.to_byte() as u64;
        let ecdsa_sig = EcdsaSignature { r, s, v };
        tx.ecdsa_signature = Some(ecdsa_sig);

        // Verify the original signature works
        assert!(
            tx.verify_signature(1).unwrap(),
            "Original signature should be valid"
        );

        // Tamper with the signature - modify r value
        let mut tampered_tx = tx.clone();
        if let Some(ref mut sig) = tampered_tx.ecdsa_signature {
            sig.r[0] = sig.r[0].wrapping_add(1); // Flip a byte in r
        }

        // Tampered signature should fail verification
        let result = tampered_tx.verify_signature(1);
        assert!(result.is_ok(), "verify_signature should return Ok");
        assert!(
            !result.unwrap(),
            "Tampered ECDSA signature should fail verification"
        );

        // Tamper with s value
        let mut tampered_tx2 = tx.clone();
        if let Some(ref mut sig) = tampered_tx2.ecdsa_signature {
            sig.s[15] = !sig.s[15]; // Invert a byte in s
        }
        let result2 = tampered_tx2.verify_signature(1);
        assert!(result2.is_ok(), "verify_signature should return Ok");
        assert!(
            !result2.unwrap(),
            "Tampered ECDSA signature (s) should fail verification"
        );
    }

    /// Test 3: ECDSA with wrong chain_id fails verification
    #[test]
    fn test_verify_ecdsa_wrong_chain_id() {
        use alloy_rlp::{BytesMut, Encodable};
        use k256::ecdsa::{SigningKey, VerifyingKey};
        use rand_core::OsRng;
        use sha3::{Digest, Keccak256};

        // Create a test key pair
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);

        // Derive address from public key
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();
        let pub_key = &public_key_bytes[1..];

        let test_address = derive_eth_address(pub_key);

        // Create transaction signed with chain_id 1337
        let correct_chain_id: u64 = 1337;
        let mut tx = Transaction::new(
            test_address,
            [0x02; 20],
            1_000_000_000_000_000_000,
            21_000,
            0,
        );
        tx.chain_id = Some(correct_chain_id);
        tx.hash = tx.calculate_hash();

        // Sign with EIP-155 using chain_id 1337
        let mut buf = BytesMut::new();
        tx.nonce.encode(&mut buf);
        let gas_price = if tx.gas_limit > 0 {
            tx.fee / (tx.gas_limit as u128)
        } else {
            0
        };
        gas_price.encode(&mut buf);
        tx.gas_limit.encode(&mut buf);
        tx.to.as_ref().encode(&mut buf);
        tx.value.encode(&mut buf);
        tx.data.encode(&mut buf);
        correct_chain_id.encode(&mut buf);
        0u8.encode(&mut buf);
        0u8.encode(&mut buf);

        let mut message_digest = Keccak256::new();
        message_digest.update(&buf[..]);
        let (signature, recovery_id) = signing_key
            .sign_digest_recoverable(message_digest.clone())
            .expect("Failed to sign");

        let sig_bytes = signature.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig_bytes[..32]);
        s.copy_from_slice(&sig_bytes[32..]);

        // v = chain_id * 2 + 35 + recovery_id = 1337 * 2 + 35 + rec_id
        let v = correct_chain_id * 2 + 35 + recovery_id.to_byte() as u64;
        let ecdsa_sig = EcdsaSignature { r, s, v };
        tx.ecdsa_signature = Some(ecdsa_sig);

        // Verify with correct chain_id in transaction
        assert!(
            tx.verify_signature(1).unwrap(),
            "Signature with matching chain_id should verify"
        );

        // Now create a transaction with WRONG chain_id in the transaction field
        // but the signature v value still encodes chain_id 1337
        let mut tx_wrong_chain = tx.clone();
        tx_wrong_chain.chain_id = Some(1338); // Different chain_id in tx field
        tx_wrong_chain.hash = tx_wrong_chain.calculate_hash();

        // The signature was computed with chain_id 1337
        // Verification should fail because the derived address won't match
        let result = tx_wrong_chain.verify_signature(1);
        assert!(result.is_ok(), "verify_signature should return Ok");
        // The verification fails because the signing hash includes the chain_id,
        // so recovering the address with wrong chain_id produces different results
        assert!(
            !result.unwrap(),
            "Signature with wrong chain_id should fail"
        );
    }

    /// Test 4: Valid Dilithium3 signature verification
    #[test]
    fn test_verify_dilithium3_valid() {
        // Create a new Dilithium3 account
        let pq_account = crate::pqc::PqAccount::new_dilithium3();
        let from_address = pq_account.address();

        // Create a transaction from this PQ account
        let tx = Transaction::new(
            from_address,
            [0x03; 20],
            500_000_000_000_000_000, // 0.5 IDAG
            21_000,
            1,
        );

        // Sign with Dilithium3
        let signed_tx = tx
            .sign_pq(&pq_account)
            .expect("Dilithium3 signing should succeed");

        // Verify signature
        let result = signed_tx.verify_signature(1);
        assert!(result.is_ok(), "verify_signature should return Ok");
        assert!(result.unwrap(), "Valid Dilithium3 signature should verify");
    }

    /// Test 5: Dilithium3 with corrupted key returns error (not panic)
    #[test]
    fn test_verify_dilithium3_corrupted_key() {
        use crate::pqc::{PqAccount, PqAccountType, PqSignature};

        // Create a valid Dilithium3 account
        let pq_account = PqAccount::new_dilithium3();
        let from_address = pq_account.address();

        // Create a transaction
        let tx = Transaction::new(from_address, [0x04; 20], 100_000_000_000_000_000, 21_000, 2);

        // Try to sign with corrupted/truncated secret key
        let corrupted_secret = vec![0u8; 100]; // Truncated, should be 4032 bytes
        let corrupted_public = vec![0u8; 100]; // Truncated, should be 1952 bytes

        let corrupted_account = PqAccount::from_keypair(
            PqAccountType::Dilithium3,
            corrupted_secret,
            corrupted_public,
        );

        // from_keypair should reject invalid public key size
        assert!(
            corrupted_account.is_err(),
            "from_keypair should reject truncated public key"
        );

        // Also test that verification with manually constructed invalid signature returns false, not panic
        // Create a PqSignature with wrong sizes
        let bad_sig = PqSignature::new(
            PqAccountType::Dilithium3,
            vec![0u8; 10], // Way too small
            vec![0u8; 10], // Way too small
        );

        let mut tx_with_bad_sig = tx.clone();
        tx_with_bad_sig.pq_signature = Some(bad_sig);

        // Verify should return Ok(false), not panic
        let result = tx_with_bad_sig.verify_signature(1);
        assert!(
            result.is_ok(),
            "verify_signature should not panic on corrupted key"
        );
        assert!(
            !result.unwrap(),
            "Corrupted Dilithium3 signature should fail verification"
        );

        // Test with correct size but zeroed signature - should fail, not panic
        let zeroed_sig = PqSignature::new(
            PqAccountType::Dilithium3,
            vec![0u8; 3293], // Correct signature size
            vec![0u8; 1952], // Correct public key size
        );

        let mut tx_with_zeroed_sig = tx;
        tx_with_zeroed_sig.pq_signature = Some(zeroed_sig);

        let result = tx_with_zeroed_sig.verify_signature(1);
        assert!(
            result.is_ok(),
            "verify_signature should not panic on zeroed signature"
        );
        assert!(
            !result.unwrap(),
            "Zeroed Dilithium3 signature should fail verification"
        );
    }

    /// Test 6: Zero address genesis transaction is valid
    #[test]
    fn test_verify_zero_address_genesis() {
        // Create an unsigned transaction from zero address
        let tx = Transaction {
            from: [0u8; 20].into(), // Zero address
            to: [0x01; 20].into(),
            value: 1_000_000,
            fee: 0,
            nonce: 0,
            data: vec![],
            gas_limit: 21_000,
            hash: [0u8; 32].into(),
            max_fee_per_gas: None, // Legacy transaction
            max_priority_fee_per_gas: None,
            signature: vec![],  // Empty signature
            public_key: vec![], // Empty public key
            pq_signature: None,
            ecdsa_signature: None,
            chain_id: None,
            execute_at_block: None,
            execute_at_timestamp: None,
            multisig_signatures: None,
        };

        // Verify at genesis (block_height = 0) should succeed
        let result = tx.verify_signature(0);
        assert!(
            result.is_ok(),
            "verify_signature should return Ok for genesis tx"
        );
        assert!(
            result.unwrap(),
            "Zero address transaction at genesis should be valid"
        );
    }

    /// Test 7: Zero address non-genesis transaction returns error
    #[test]
    fn test_verify_zero_address_non_genesis() {
        // Create an unsigned transaction from zero address
        let tx = Transaction {
            from: [0u8; 20].into(), // Zero address
            to: [0x01; 20].into(),
            value: 1_000_000,
            fee: 0,
            nonce: 0,
            data: vec![],
            gas_limit: 21_000,
            hash: [0u8; 32].into(),
            max_fee_per_gas: None, // Legacy transaction
            max_priority_fee_per_gas: None,
            signature: vec![],  // Empty signature
            public_key: vec![], // Empty public key
            pq_signature: None,
            ecdsa_signature: None,
            chain_id: None,
            execute_at_block: None,
            execute_at_timestamp: None,
            multisig_signatures: None,
        };

        // Verify at non-genesis (block_height = 1) should fail with specific error
        let result = tx.verify_signature(1);
        assert!(
            result.is_err(),
            "verify_signature should return Err for non-genesis system tx"
        );
        let err_msg = result.unwrap_err();
        assert!(
            err_msg.contains("system transactions only valid at genesis"),
            "Error message should contain 'system transactions only valid at genesis', got: {}",
            err_msg
        );
    }

    /// Test 8: SphincsPlus verification returns error (not silent false)
    #[test]
    fn test_verify_sphincsplus_returns_error() {
        use crate::pqc::{PqAccountType, PqSignature};

        // Create a transaction
        let tx = Transaction::new([0x05; 20], [0x06; 20], 100_000_000, 21_000, 3);

        // Create a SphincsPlus signature (not yet implemented)
        let sphincs_sig = PqSignature::new(
            PqAccountType::SphincsPlus,
            vec![0u8; 7856], // SphincsPlus signature size
            vec![0u8; 32],   // SphincsPlus public key size
        );

        let mut tx_with_sphincs = tx;
        tx_with_sphincs.pq_signature = Some(sphincs_sig);

        // Verify should return Ok(false), not panic
        // The verification returns false (logged as warning) but doesn't error
        let result = tx_with_sphincs.verify_signature(1);
        assert!(
            result.is_ok(),
            "verify_signature should return Ok (not panic) for SphincsPlus"
        );
        assert!(
            !result.unwrap(),
            "SphincsPlus signature should fail verification (not implemented)"
        );
    }

    /// A PQ signature from a key that does not own `from` must never authorize the tx.
    #[test]
    fn test_pq_signature_not_bound_to_sender_is_rejected() {
        use crate::pqc::PqAccount;

        let victim = [0x11u8; 20];
        let attacker_key = PqAccount::new_dilithium3();
        let forged = Transaction::new(victim, [0x22u8; 20], 1_000, 21_000, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&attacker_key)
            .expect("signing works");

        assert_eq!(forged.verify_signature(1), Ok(false));
        assert_eq!(forged.verify_signature_for_consensus(1, false), Ok(false));
    }

    /// The legitimate owner of a PQ address can sign, with any of the algorithms.
    #[test]
    fn test_pq_signature_from_owner_is_accepted() {
        use crate::pqc::PqAccount;

        for owner in [
            PqAccount::new_dilithium3(),
            PqAccount::new_ml_dsa_87(),
            PqAccount::new_sphincsplus().expect("SLH-DSA keygen"),
        ] {
            let tx = Transaction::new(owner.address(), [0x22u8; 20], 1_000, 21_000, 0)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign_pq(&owner)
                .expect("signing works");
            assert_eq!(tx.verify_signature_for_consensus(1, false), Ok(true));
        }
    }

    /// Consensus rejects a valid Ed25519 signature unless classical signatures are allowed.
    #[test]
    fn test_classical_signature_rejected_by_consensus_rule() {
        let secret_key = [7u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret_key);
        let from = derive_eth_address(signing_key.verifying_key().as_bytes());
        let tx = Transaction::new(from, [0x22u8; 20], 1_000, 21_000, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign(&secret_key);

        assert_eq!(
            tx.verify_signature(1),
            Ok(true),
            "signature itself is valid"
        );
        assert_eq!(tx.verify_signature_for_consensus(1, true), Ok(true));
        assert_eq!(tx.verify_signature_for_consensus(1, false), Ok(false));
    }

    /// Genesis and a signed block are not slim. `slim` empties the signature and
    /// public key bytes and nothing else, and only then is a block slim.
    #[test]
    fn test_only_a_slimmed_block_is_slim() {
        use crate::pqc::{PqAccount, SignaturePurpose};

        // Genesis: an unsigned header and the unsigned system transaction.
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![Transaction::new([0u8; 20], [1u8; 20], 1_000, 0, 0)],
        );
        assert!(!genesis.is_slim());
        let mut slimmed_genesis = genesis.clone();
        slimmed_genesis.slim();
        assert!(!slimmed_genesis.is_slim(), "nothing to empty");
        assert_eq!(
            bincode::serialize(&slimmed_genesis).unwrap(),
            bincode::serialize(&genesis).unwrap()
        );

        // A block as a miner makes it: a signed transaction and a signed header.
        let account = PqAccount::new_dilithium3();
        let tx = Transaction::new(account.address(), [2u8; 20], 1, 21_000_000_000_000, 0)
            .sign_pq(&account)
            .unwrap();
        let mut block = Block::new(
            BlockHeader::new(vec![genesis.hash], 1, StreamType::StreamA, 4, 1_000_000_000),
            vec![tx],
        );
        let miner = PqAccount::new_ml_dsa_87();
        block.header.pq_signature = Some(
            miner
                .sign(
                    SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .unwrap(),
        );
        assert!(!block.is_slim());

        let mut slim = block.clone();
        slim.slim();
        assert!(slim.is_slim());
        for (slim_sig, full_sig) in [
            (&slim.header.pq_signature, &block.header.pq_signature),
            (
                &slim.transactions[0].pq_signature,
                &block.transactions[0].pq_signature,
            ),
        ] {
            let (slim_sig, full_sig) = (slim_sig.as_ref().unwrap(), full_sig.as_ref().unwrap());
            assert_eq!(slim_sig.account_type, full_sig.account_type);
            assert!(slim_sig.signature.is_empty() && slim_sig.public_key.is_empty());
            assert!(full_sig.verify_size());
        }
        // Everything else is as it was: putting the bytes back gives the block.
        assert_eq!(slim.hash, block.hash);
        let mut restored = slim.clone();
        restored.header.pq_signature = block.header.pq_signature.clone();
        restored.transactions[0].pq_signature = block.transactions[0].pq_signature.clone();
        assert_eq!(
            bincode::serialize(&restored).unwrap(),
            bincode::serialize(&block).unwrap()
        );
        // The hash commits to the transaction signatures, so a slim block must
        // never be hashed again.
        assert_eq!(block.calculate_hash(), block.hash);
        assert_ne!(slim.calculate_hash(), block.hash);
    }
}

/// Serialized bytes, for a limit: what cannot be serialized is over any.
fn limited_bytes(value: &impl Serialize) -> usize {
    bincode::serialized_size(value)
        .ok()
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(usize::MAX)
}

/// Bytes of `sig`'s public key that LIM-1 leaves out in a block of this
/// `hash_version`. A key counts unless it and its signature have the lengths of their
/// account type. The size is checked before the signatures are, and so a key left out
/// always comes with a longer signature that counts: no block over 6.3 MiB in
/// full passes.
fn uncounted_key_bytes(sig: &Option<crate::pqc::PqSignature>, hash_version: u8) -> usize {
    match sig {
        Some(sig)
            if hash_version >= crate::consensus::forks::RULES_VERSION_FORK7
                && sig.verify_size() =>
        {
            sig.public_key.len()
        }
        _ => 0,
    }
}

impl Transaction {
    /// Bytes this transaction adds to `Block::limited_size` of a block with this
    /// `hash_version`.
    pub fn limited_size(&self, hash_version: u8) -> usize {
        limited_bytes(self).saturating_sub(uncounted_key_bytes(&self.pq_signature, hash_version))
    }
}

/// Block
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    pub hash: Hash,
}

impl Block {
    /// What the miner signs, and for which purpose (HDR-4). From Fork 6 on, the block
    /// hash, which commits every header field but the signature and, through the
    /// transactions commitment, the body. Before it, the header's signing hash.
    ///
    /// Chosen by `hash_version`, which every node checks against the block number
    /// (HDR-2) before the signature. The block hash is the declared one: whoever
    /// verifies the signature also recomputes the hash.
    pub fn miner_signed_message(&self) -> (crate::pqc::SignaturePurpose, Hash) {
        if self.header.hash_version >= crate::consensus::forks::RULES_VERSION_FORK6 {
            (crate::pqc::SignaturePurpose::BlockHashV2, self.hash)
        } else {
            (
                crate::pqc::SignaturePurpose::BlockHeader,
                self.header.calculate_signing_hash(),
            )
        }
    }

    /// Bytes of the block that count toward `MAX_BLOCK_SIZE` (LIM-1). From Fork 7 on,
    /// chosen by `hash_version` as in `miner_signed_message`, that is its size without
    /// the public keys, which nodes store and sync once.
    pub fn limited_size(&self) -> usize {
        let version = self.header.hash_version;
        std::iter::once(&self.header.pq_signature)
            .chain(self.transactions.iter().map(|tx| &tx.pq_signature))
            .fold(limited_bytes(self), |size, sig| {
                size.saturating_sub(uncounted_key_bytes(sig, version))
            })
    }

    /// Bytes of the block as it travels. The block store leaves out public keys it
    /// already has.
    pub fn encoded_size(&self) -> usize {
        bincode::serialized_size(self).map_or(0, |size| size as usize)
    }

    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Self {
        let mut block = Self {
            header,
            transactions,
            hash: Hash::zero(),
        };
        block.hash = block.calculate_hash();
        block
    }

    /// A block with a hash the caller already has (a miner's found hash) or does
    /// not need (sizing a template). `new` computes it, which on Stream B is a
    /// full proof-of-work hash.
    pub fn with_hash(header: BlockHeader, transactions: Vec<Transaction>, hash: Hash) -> Self {
        Self {
            header,
            transactions,
            hash,
        }
    }

    /// Whether this is a slim copy (`slim`): the header or a transaction has a
    /// `pq_signature` with no signature bytes. A block that passed validation never
    /// looks slim: every signature it carries was verified, and where there is none
    /// (the genesis header, its system transaction) the field is `None`, not empty.
    /// A slim block must not be hashed, verified, sized, stored or sent; the block
    /// store refuses it.
    pub fn is_slim(&self) -> bool {
        let emptied = |sig: &Option<crate::pqc::PqSignature>| {
            sig.as_ref().is_some_and(|sig| sig.signature.is_empty())
        };
        emptied(&self.header.pq_signature)
            || self.transactions.iter().any(|tx| emptied(&tx.pq_signature))
    }

    /// Bytes that `slim` drops: signatures, public keys and transaction data.
    pub(crate) fn slim_bytes(&self) -> usize {
        let signatures: usize = std::iter::once(&self.header.pq_signature)
            .chain(self.transactions.iter().map(|tx| &tx.pq_signature))
            .flatten()
            .map(|sig| sig.signature.len() + sig.public_key.len())
            .sum();
        signatures
            + self
                .transactions
                .iter()
                .map(|tx| tx.data.len())
                .sum::<usize>()
    }

    /// Make this a slim copy: empty the signature and public key bytes of the
    /// header's and every transaction's `pq_signature`, and every transaction's
    /// `data`, and free their memory. Signatures are nearly all of a transfer's size
    /// (about 7.2 KB each for ML-DSA-87); `data` can be up to 128 KB a transaction.
    /// The account types and every other field, `hash` included, stay as they are.
    /// The chain keeps old blocks this way in memory and reads the full block from
    /// the block store when one is asked for (`Blockchain::full_block`).
    pub(crate) fn slim(&mut self) {
        let empty = |sig: &mut Option<crate::pqc::PqSignature>| {
            if let Some(sig) = sig {
                sig.signature = Vec::new();
                sig.public_key = Vec::new();
            }
        };
        empty(&mut self.header.pq_signature);
        for tx in &mut self.transactions {
            empty(&mut tx.pq_signature);
            tx.data = Vec::new();
        }
    }

    /// Calculate block hash
    pub fn calculate_hash(&self) -> Hash {
        match self.header.stream_type {
            StreamType::StreamA => {
                let commitment = crate::pow::transactions_commitment(&self.transactions);
                crate::pow::hash_blake3(&self.header, &commitment)
            }
            StreamType::StreamB => {
                let commitment = crate::pow::transactions_commitment(&self.transactions);
                crate::pow::hash_argon2d(&self.header, &commitment)
            }
            _ => {
                let mut hasher = Keccak256::new();
                hasher.update(&self.header.calculate_header_hash());
                for tx in &self.transactions {
                    hasher.update(&tx.hash);
                    hasher.update(tx.witness_hash());
                }
                let result = hasher.finalize();
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&result);
                Hash(hash)
            }
        }
    }
}
