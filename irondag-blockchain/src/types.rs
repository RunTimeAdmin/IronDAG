//! Common types used throughout the blockchain

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha3::{Digest, Keccak256};
use std::fmt;
use std::ops::{Deref, Index};

/// Consensus era of this build. Every genesis restart that changes the rules starts
/// a new era (D-1): the era goes into the genesis block, so the genesis hash changes;
/// it is stamped in the data directory, so a node refuses data from another era; and
/// its capability bit is required of peers. Bump it, `DEFAULT_CHAIN_ID` and the
/// required era capability together, and add the era's row to the table in
/// `network::tests::test_era_constants_move_together`, which checks all three.
/// Era 3 is Fork 3. Era 4 adds Fork 4 (Shanghai EVM rules), EIP-6780 SELFDESTRUCT
/// (H-1) and the state digest in every header (H-2).
pub const NETWORK_ERA: u32 = 4;

/// Default IronDAG chain ID, new in each era so a transaction signed in one era is
/// refused in the next (it is part of every transaction hash). 11567 was eras 1 and
/// 2; 11568 was era 3; 11569 is era 4.
/// Override via --chain-id for a separate testnet deployment.
pub const DEFAULT_CHAIN_ID: u64 = 11569;

/// Legacy alias for DEFAULT_CHAIN_ID (deprecated, use DEFAULT_CHAIN_ID instead)
pub const CHAIN_ID: u64 = DEFAULT_CHAIN_ID;

// ============================================================================
// Address: 20-byte Ethereum-style address (newtype wrapper for type safety)
// ============================================================================

/// 20-byte Ethereum-style address wrapped in a newtype for compile-time type safety.
/// Prevents accidental mixing with Hash types.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// Create a new Address from bytes
    pub const fn new(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Create a zero address
    pub const fn zero() -> Self {
        Self([0u8; 20])
    }

    /// Check if this is the zero address
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 20]
    }

    /// Convert to hex string with 0x prefix
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Parse from hex string (with or without 0x prefix)
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        if s.len() != 40 {
            return Err(format!("Address must be 40 hex chars, got {}", s.len()));
        }
        let bytes = hex::decode(s).map_err(|e| format!("Invalid hex: {}", e))?;
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address(0x{})", hex::encode(self.0))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl From<[u8; 20]> for Address {
    fn from(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }
}

impl From<Address> for [u8; 20] {
    fn from(addr: Address) -> Self {
        addr.0
    }
}

impl AsRef<[u8]> for Address {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for Address {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Index<usize> for Address {
    type Output = u8;

    fn index(&self, index: usize) -> &Self::Output {
        &self.0[index]
    }
}

/// JSON, TOML and other human-readable formats get `0x` hex. Binary formats
/// (bincode on disk and on the wire) get the raw bytes: 20 for an `Address`, 32 for
/// a `Hash`, with no length prefix, instead of a 50- or 74-byte hex string.
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&format!("0x{}", hex::encode(self.0)))
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !deserializer.is_human_readable() {
            return <[u8; 20]>::deserialize(deserializer).map(Self);
        }
        let s = String::deserialize(deserializer)?;
        let s = s.strip_prefix("0x").unwrap_or(&s);
        if s.len() != 40 {
            return Err(serde::de::Error::custom(format!(
                "Address must be 40 hex chars, got {}",
                s.len()
            )));
        }
        let bytes = hex::decode(s).map_err(serde::de::Error::custom)?;
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

// ============================================================================
// Hash: 32-byte hash (newtype wrapper for type safety)
// ============================================================================

/// 32-byte hash wrapped in a newtype for compile-time type safety.
/// Prevents accidental mixing with Address types.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// Create a new Hash from bytes
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Create a zero hash
    pub const fn zero() -> Self {
        Self([0u8; 32])
    }

    /// Check if this is the zero hash
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }

    /// Convert to hex string with 0x prefix
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Parse from hex string (with or without 0x prefix)
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        if s.len() != 64 {
            return Err(format!("Hash must be 64 hex chars, got {}", s.len()));
        }
        let bytes = hex::decode(s).map_err(|e| format!("Invalid hex: {}", e))?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash(0x{})", hex::encode(self.0))
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl From<[u8; 32]> for Hash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Hash> for [u8; 32] {
    fn from(hash: Hash) -> Self {
        hash.0
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for Hash {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Index<usize> for Hash {
    type Output = u8;

    fn index(&self, index: usize) -> &Self::Output {
        &self.0[index]
    }
}

/// Hex in human-readable formats, 32 raw bytes in binary ones (see `Address`).
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&format!("0x{}", hex::encode(self.0)))
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !deserializer.is_human_readable() {
            return <[u8; 32]>::deserialize(deserializer).map(Self);
        }
        let s = String::deserialize(deserializer)?;
        let s = s.strip_prefix("0x").unwrap_or(&s);
        if s.len() != 64 {
            return Err(serde::de::Error::custom(format!(
                "Hash must be 64 hex chars, got {}",
                s.len()
            )));
        }
        let bytes = hex::decode(s).map_err(serde::de::Error::custom)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

// ============================================================================
// Genesis Configuration
// ============================================================================

/// Genesis block configuration. Can be loaded from a TOML file or use defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    /// Chain identifier
    pub chain_id: u64,
    /// Genesis block timestamp (Unix seconds). 0 = use current time.
    pub timestamp: u64,
    /// Initial account allocations: address -> balance
    #[serde(default)]
    pub allocations: Vec<GenesisAllocation>,
}

/// Genesis allocation entry for pre-funding accounts at genesis.
///
/// Every allocation must prove its address belongs to a post-quantum key (design item
/// D0b): `public_key` must derive `address`, and `signature` must be that key's
/// signature over (chain ID, address, balance). Funds on a classical address could
/// never be spent, or could be taken by anyone who knows its key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisAllocation {
    /// Hex-encoded address (with or without 0x prefix)
    pub address: String,
    /// Initial balance in base units (a JSON or TOML string, or a number)
    #[serde(deserialize_with = "deserialize_u128_from_str_or_num")]
    pub balance: u128,
    /// Hex-encoded ML-DSA-65 (1952 bytes), ML-DSA-87 (2592 bytes) or SLH-DSA-SHA2-192s
    /// (48 bytes) public key
    #[serde(default)]
    pub public_key: String,
    /// Hex-encoded signature by `public_key` over `signing_hash(chain_id)`
    #[serde(default)]
    pub signature: String,
}

/// Accept a u128 written as a string (needed for large balances) or as a number.
fn deserialize_u128_from_str_or_num<'de, D>(deserializer: D) -> Result<u128, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrNum {
        Str(String),
        Num(u64),
    }
    match StrOrNum::deserialize(deserializer)? {
        StrOrNum::Str(s) => s.trim().parse::<u128>().map_err(serde::de::Error::custom),
        StrOrNum::Num(n) => Ok(u128::from(n)),
    }
}

/// Domain separator for genesis allocation signatures.
const GENESIS_ALLOCATION_DOMAIN: &[u8] = b"IronDAG genesis allocation v1";
const GENESIS_ERA_DOMAIN: &[u8] = b"IronDAG genesis era v1";

impl GenesisAllocation {
    /// Validate the allocation entry
    /// - Address must be valid hex (with or without 0x prefix), 40 hex chars
    /// - Balance must be > 0
    pub fn validate(&self) -> Result<(), String> {
        // Strip 0x prefix if present
        let addr_hex = self.address.strip_prefix("0x").unwrap_or(&self.address);

        // Validate address format (40 hex chars = 20 bytes)
        if addr_hex.len() != 40 {
            return Err(format!(
                "Invalid address length for '{}': expected 40 hex chars, got {}",
                self.address,
                addr_hex.len()
            ));
        }

        if !addr_hex.chars().all(|c: char| c.is_ascii_hexdigit()) {
            return Err(format!(
                "Invalid address format for '{}': must be hexadecimal",
                self.address
            ));
        }

        // Validate balance > 0
        if self.balance == 0 {
            return Err(format!(
                "Invalid balance for '{}': must be greater than 0",
                self.address
            ));
        }

        Ok(())
    }

    /// Hash the owner signs: domain, chain ID, address and balance.
    pub fn signing_hash(&self, chain_id: u64) -> Result<Hash, String> {
        let address = self.address_bytes()?;
        let mut data = Vec::with_capacity(GENESIS_ALLOCATION_DOMAIN.len() + 8 + 20 + 16);
        data.extend_from_slice(GENESIS_ALLOCATION_DOMAIN);
        data.extend_from_slice(&chain_id.to_le_bytes());
        data.extend_from_slice(&address.0);
        data.extend_from_slice(&self.balance.to_le_bytes());
        Ok(keccak256(&data))
    }

    /// Build an allocation signed by `account`, paying `balance` to its address.
    pub fn signed(
        account: &crate::pqc::PqAccount,
        balance: u128,
        chain_id: u64,
    ) -> Result<Self, String> {
        let mut allocation = Self {
            address: format!("0x{}", hex::encode(account.address())),
            balance,
            public_key: hex::encode(account.public_key()),
            signature: String::new(),
        };
        let signature = account.sign(
            crate::pqc::SignaturePurpose::GenesisAllocation,
            &allocation.signing_hash(chain_id)?,
        )?;
        allocation.signature = hex::encode(&signature.signature);
        Ok(allocation)
    }

    /// Check the allocation proves a post-quantum key for its address (D0b): the public
    /// key derives the address and the signature over `signing_hash(chain_id)` verifies.
    pub fn verify_pq_ownership(&self, chain_id: u64) -> Result<(), String> {
        use crate::pqc::{PqAccount, PqAccountType, PqSignature};

        if self.public_key.is_empty() || self.signature.is_empty() {
            return Err(format!(
                "Allocation for '{}' has no post-quantum public key and signature",
                self.address
            ));
        }
        let decode = |field: &str, value: &str| {
            hex::decode(value.strip_prefix("0x").unwrap_or(value)).map_err(|e| {
                format!(
                    "Allocation for '{}': bad {} hex: {}",
                    self.address, field, e
                )
            })
        };
        let public_key = decode("public_key", &self.public_key)?;
        let signature = decode("signature", &self.signature)?;
        // The three key sizes differ, so the size names the scheme.
        let account_type = [
            PqAccountType::Dilithium3,
            PqAccountType::MlDsa87,
            PqAccountType::SphincsPlus,
        ]
        .into_iter()
        .find(|t| t.public_key_size() == public_key.len())
        .ok_or_else(|| {
            format!(
                "Allocation for '{}': public key is not ML-DSA-65, ML-DSA-87 or SLH-DSA-SHA2-192s",
                self.address
            )
        })?;
        let pq_signature = PqSignature::new(account_type, signature, public_key);
        if !pq_signature.verify_size() {
            return Err(format!(
                "Allocation for '{}': signature has the wrong size",
                self.address
            ));
        }
        if pq_signature.signer_address() != self.address_bytes()? {
            return Err(format!(
                "Allocation for '{}': public key does not derive this address",
                self.address
            ));
        }
        if !PqAccount::verify_signature(
            crate::pqc::SignaturePurpose::GenesisAllocation,
            &self.signing_hash(chain_id)?,
            &pq_signature,
        ) {
            return Err(format!(
                "Allocation for '{}': signature does not verify for chain {}",
                self.address, chain_id
            ));
        }
        Ok(())
    }

    /// Get the normalized address (lowercase, without 0x prefix) for comparison
    pub fn normalized_address(&self) -> String {
        self.address
            .strip_prefix("0x")
            .unwrap_or(&self.address)
            .to_lowercase()
    }

    /// Parse address bytes from the hex string
    pub fn address_bytes(&self) -> Result<Address, String> {
        let addr_hex = self.address.strip_prefix("0x").unwrap_or(&self.address);

        if addr_hex.len() != 40 || !addr_hex.chars().all(|c: char| c.is_ascii_hexdigit()) {
            return Err(format!("Invalid address format: {}", self.address));
        }

        let bytes =
            hex::decode(addr_hex).map_err(|e| format!("Failed to decode address hex: {}", e))?;

        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes);
        Ok(Address(address))
    }
}

impl PartialOrd for GenesisAllocation {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GenesisAllocation {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Sort by normalized address for deterministic ordering
        self.normalized_address().cmp(&other.normalized_address())
    }
}

impl Default for GenesisConfig {
    fn default() -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            timestamp: 1735689600, // January 1, 2026, 00:00:00 UTC
            // No default allocations: every allocation needs its owner's PQ key (D0b).
            allocations: Vec::new(),
        }
    }
}

impl GenesisConfig {
    /// Largest genesis file accepted.
    pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

    /// Load a genesis config: JSON for a `.json` path, TOML otherwise. Errors are
    /// returned, never replaced by defaults, so a typo cannot silently change genesis.
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("Cannot read genesis file {}: {}", path.display(), e))?
            .len();
        if size > Self::MAX_FILE_BYTES {
            return Err(format!(
                "Genesis file {} exceeds {} bytes",
                path.display(),
                Self::MAX_FILE_BYTES
            ));
        }
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Cannot read genesis file {}: {}", path.display(), e))?;
        let is_json = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        if is_json {
            serde_json::from_str(&content)
                .map_err(|e| format!("Invalid genesis JSON {}: {}", path.display(), e))
        } else {
            toml::from_str(&content)
                .map_err(|e| format!("Invalid genesis TOML {}: {}", path.display(), e))
        }
    }

    /// What the genesis block's `state_root` commits to: the network era, the chain ID
    /// and the allocations digest. Nodes of different eras or chains, or with
    /// different allocations, get different genesis hashes and never peer (D-1, D0b).
    pub fn genesis_commitment(era: u32, chain_id: u64, allocations_digest: Hash) -> Hash {
        let mut data = Vec::with_capacity(GENESIS_ERA_DOMAIN.len() + 4 + 8 + 32);
        data.extend_from_slice(GENESIS_ERA_DOMAIN);
        data.extend_from_slice(&era.to_le_bytes());
        data.extend_from_slice(&chain_id.to_le_bytes());
        data.extend_from_slice(&allocations_digest.0);
        keccak256(&data)
    }

    /// Digest of the allocations, committed in the genesis block's `state_root` so that
    /// nodes with different allocations have different genesis blocks and never peer.
    /// Order-independent: allocations are sorted by address first.
    pub fn allocations_digest(allocations: &[GenesisAllocation]) -> Result<Hash, String> {
        let mut sorted = allocations.to_vec();
        sorted.sort();
        let mut data = Vec::with_capacity(GENESIS_ALLOCATION_DOMAIN.len() + sorted.len() * 36);
        data.extend_from_slice(GENESIS_ALLOCATION_DOMAIN);
        for allocation in &sorted {
            data.extend_from_slice(&allocation.address_bytes()?.0);
            data.extend_from_slice(&allocation.balance.to_le_bytes());
        }
        Ok(keccak256(&data))
    }
}

// ============================================================================
// Mining Stream Types
// ============================================================================

/// Mining stream types for BraidCore architecture
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StreamType {
    /// Stream A: ASIC mining (Blake3, 10s blocks)
    StreamA,
    /// Stream B: CPU mining (Argon2d, 5s blocks); GPU via OpenCL planned
    StreamB,
    /// Stream C: no blocks accepted (its ZK proof design was removed in era 4)
    StreamC,
}

impl StreamType {
    /// Convert stream type to bytes for hashing
    pub fn to_bytes(&self) -> [u8; 1] {
        match self {
            StreamType::StreamA => [0],
            StreamType::StreamB => [1],
            StreamType::StreamC => [2],
        }
    }
}

/// Mining difficulty
pub type Difficulty = u64;

// ============================================================================
// Helper Functions
// ============================================================================

/// Canonical keccak256 hash function used throughout the codebase.
/// This provides a single, consistent implementation for Ethereum-compatible hashing.
pub fn keccak256(data: &[u8]) -> Hash {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&result);
    Hash(output)
}

/// Derive an Ethereum-style address from a public key.
/// Returns the last 20 bytes of keccak256(public_key).
pub fn derive_eth_address(public_key: &[u8]) -> Address {
    let hash = keccak256(public_key);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash.0[12..32]);
    Address(addr)
}

/// Parse a hex string to Address (convenience function for RPC)
pub fn hex_to_address(s: &str) -> Result<Address, String> {
    Address::from_hex(s)
}

/// Parse a hex string to Hash (convenience function for RPC)
pub fn hex_to_hash(s: &str) -> Result<Hash, String> {
    Hash::from_hex(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn hash(b: u8) -> Hash {
        Hash([b; 32])
    }

    #[test]
    fn bincode_stores_raw_bytes() {
        assert_eq!(bincode::serialize(&hash(7)).unwrap(), vec![7u8; 32]);
        assert_eq!(
            bincode::serialize(&Address([9; 20])).unwrap(),
            vec![9u8; 20]
        );
        assert_eq!(
            bincode::serialized_size(&vec![hash(1); 3]).unwrap(),
            8 + 3 * 32
        );
    }

    #[test]
    fn bincode_round_trips() {
        let value = (
            hash(3),
            Address([4; 20]),
            vec![hash(5)],
            Some(Address([6; 20])),
        );
        let map: HashMap<Hash, Address> = [(hash(1), Address([2; 20]))].into();
        let bytes = bincode::serialize(&(value.clone(), map.clone())).unwrap();
        assert_eq!(
            bincode::deserialize::<(_, HashMap<Hash, Address>)>(&bytes).unwrap(),
            (value, map)
        );
    }

    #[test]
    fn bincode_refuses_short_input() {
        assert!(bincode::deserialize::<Hash>(&[0u8; 31]).is_err());
        assert!(bincode::deserialize::<Address>(&[0u8; 19]).is_err());
    }

    #[test]
    fn json_stays_hex() {
        let h = hash(0xab);
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(json, format!("\"0x{}\"", "ab".repeat(32)));
        assert_eq!(serde_json::from_str::<Hash>(&json).unwrap(), h);
        let a = Address([0xcd; 20]);
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, format!("\"0x{}\"", "cd".repeat(20)));
        assert_eq!(serde_json::from_str::<Address>(&json).unwrap(), a);
        // Map keys too, and input without the prefix.
        let map: HashMap<Hash, u8> = [(h, 1)].into();
        let json = serde_json::to_string(&map).unwrap();
        assert_eq!(
            serde_json::from_str::<HashMap<Hash, u8>>(&json).unwrap(),
            map
        );
        let bare = format!("\"{}\"", "cd".repeat(20));
        assert_eq!(serde_json::from_str::<Address>(&bare).unwrap(), a);
        assert!(serde_json::from_str::<Hash>("\"0x12\"").is_err());
    }
}
