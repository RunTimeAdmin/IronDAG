//! Error types for the blockchain
//!
//! Provides structured error handling with custom error types
//! for better error reporting and debugging.

use thiserror::Error;

/// Main blockchain error type
// ERR-003: Removed Clone derive since std::io::Error doesn't implement Clone
#[derive(Error, Debug)]
pub enum BlockchainError {
    #[error("Invalid block: {0}")]
    InvalidBlock(String),

    #[error("Invalid transaction: {0}")]
    InvalidTransaction(String),

    /// A block was rejected because this transaction could not be executed.
    /// `index` is its position in the block. Miners drop it from the pool.
    #[error("Transaction {index} ({tx_hash}) failed: {reason}")]
    TransactionFailed {
        index: usize,
        tx_hash: crate::types::Hash,
        reason: Box<BlockchainError>,
    },

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Network error: {0}")]
    Network(String),

    #[error("EVM error: {0}")]
    Evm(String),

    #[error("Consensus error: {0}")]
    Consensus(String),

    /// A valid block refused because accepting it would switch branches further
    /// back than the node allows (`MAX_REORG_UNDO`, D3b-3). It says nothing bad
    /// about the peer that sent it: an honest peer on the other side of a deep fork
    /// sends such blocks.
    #[error("Branch switch refused: {0}")]
    ReorgRefused(String),

    /// A block stamped further past this node's clock than a block may be. It can be
    /// taken later, and the slow clock may be this node's, so it says nothing bad
    /// about the peer that sent it.
    #[error("Validation error: {0}")]
    AheadOfClock(String),

    /// A block whose header commits a cumulative work other than the work of its
    /// past under the Fork 1 rule (`Blockchain::expected_cumulative_work`). Every
    /// node computes the same value, so the block is invalid for all of them.
    #[error("Block commits cumulative work {declared}, consensus requires {expected}")]
    UnexpectedCumulativeWork { declared: u128, expected: u128 },

    #[error("Block declares state root {declared}, but its selected parent's state digest is {expected}")]
    UnexpectedStateRoot {
        declared: crate::types::Hash,
        expected: crate::types::Hash,
    },

    #[error("Validation error: {0}")]
    Validation(String),

    /// A well-formed, correctly signed transaction the pool cannot take now: a
    /// duplicate, a nonce below or too far above the sender's, or a full future
    /// queue. It says nothing bad about a peer that relayed it, since peers see the
    /// chain at different moments. Shown like `Validation` so RPC callers see the
    /// same text as before.
    #[error("Validation error: {0}")]
    PoolRejected(String),

    #[error("Configuration error: {0}")]
    Config(String),

    /// ERR-003: Preserves std::io::Error to keep ErrorKind information
    #[error("IO error: {0}")]
    Io(std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Unknown error: {0}")]
    Unknown(String),

    #[error("Database version corrupted: {0}")]
    CorruptedVersion(String),

    #[error("Database version {found} is newer than supported version {supported}")]
    FutureVersion { found: u32, supported: u32 },

    #[error("This data directory holds the chain of network era {found} (0: written before eras were stamped), but this node runs era {current}. Chains of different eras are separate networks: stop the node, move the data directory away and start from genesis, or run a build for era {found}")]
    WrongNetworkEra { found: u32, current: u32 },

    #[error("This data directory stores values in storage format {found} (0: not stamped, and its stored blocks do not read back; 2: not stamped, written before undo records carried a state digest), but this node uses format {current}. This build cannot read it: stop the node, move the data directory away and resync from genesis")]
    WrongStorageFormat { found: u32, current: u32 },

    #[error("Database migration from v{from} to v{to} failed: {reason}")]
    MigrationFailed { from: u32, to: u32, reason: String },
}

/// Block validation error types for detailed failure reporting
#[derive(Error, Debug, PartialEq, Eq)]
pub enum BlockValidationError {
    #[error("Invalid transaction root: expected {expected}, computed {computed}")]
    InvalidTxRoot { expected: String, computed: String },

    #[error("Unknown parent hash: {0}")]
    UnknownParent(String),

    #[error("No parents specified for non-genesis block")]
    NoParents,

    #[error("Duplicate transaction: {0}")]
    DuplicateTransaction(String),

    #[error("Block timestamp too far in future: {timestamp} (current: {current}, max_future: {max_future})")]
    TimestampTooFarInFuture {
        timestamp: u64,
        current: u64,
        max_future: u64,
    },

    #[error("Block timestamp too old: {timestamp} (minimum: {minimum})")]
    TimestampTooOld { timestamp: u64, minimum: u64 },

    #[error(
        "Block timestamp {timestamp} is before the median time past {median} of its ancestors"
    )]
    TimestampBeforeMedianTimePast { timestamp: u64, median: u64 },

    #[error("Invalid block number: {block_number} (expected: {expected})")]
    InvalidBlockNumber { block_number: u64, expected: u64 },

    #[error("Block exceeds maximum transaction count: {count} (max: {max})")]
    MaxTransactionsExceeded { count: usize, max: usize },

    #[error("Block size exceeds maximum: {size} bytes (max: {max} bytes)")]
    BlockSizeExceeded { size: usize, max: usize },

    #[error("Parent hash count exceeds maximum: {count} (max: {max})")]
    TooManyParentHashes { count: usize, max: usize },

    #[error("Block hash mismatch: expected {expected}, computed {computed}")]
    InvalidBlockHash { expected: String, computed: String },

    #[error("Transaction {index} declares hash {declared}, its body hashes to {computed}")]
    InvalidTransactionHash {
        index: usize,
        declared: String,
        computed: String,
    },

    #[error("Genesis block must be first")]
    GenesisNotFirst,

    #[error("Block already exists")]
    DuplicateBlock,

    #[error("Block hash does not meet its difficulty of {difficulty}")]
    InsufficientProofOfWork { difficulty: u64 },

    #[error("Block declares difficulty {declared}, consensus requires {expected}")]
    UnexpectedDifficulty { declared: u64, expected: u64 },

    #[error("Block declares base fee {declared}, consensus requires {expected}")]
    UnexpectedBaseFee { declared: u128, expected: u128 },

    #[error("Blocks for this stream are not accepted from peers")]
    UnsupportedStream,

    #[error("Block declares rules version {declared}, this node requires {expected} at its number: one of the two nodes runs outdated software")]
    WrongRulesVersion { declared: u8, expected: u8 },

    #[error("Missing or invalid miner post-quantum signature: {0}")]
    InvalidMinerSignature(String),
}

impl From<std::io::Error> for BlockchainError {
    fn from(err: std::io::Error) -> Self {
        // ERR-003: Preserve the full io::Error to keep ErrorKind
        BlockchainError::Io(err)
    }
}

impl From<bincode::Error> for BlockchainError {
    fn from(err: bincode::Error) -> Self {
        BlockchainError::Serialization(err.to_string())
    }
}

impl From<String> for BlockchainError {
    fn from(err: String) -> Self {
        BlockchainError::Unknown(err)
    }
}

/// Result type alias for blockchain operations
pub type BlockchainResult<T> = Result<T, BlockchainError>;
