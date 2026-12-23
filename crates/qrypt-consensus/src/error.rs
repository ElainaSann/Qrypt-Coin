//! Consensus validation errors.

use qrypt_core::amount::{Amount, AmountError};
use qrypt_core::merkle::MerkleError;
use qrypt_transaction::TxError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("unsupported header version {0}")]
    UnsupportedHeaderVersion(u32),
    #[error("block exceeds max size: {0} bytes")]
    BlockTooLarge(usize),
    #[error("block has no coinbase or too many transactions")]
    InvalidTransactionCount,
    #[error("block hash does not satisfy PoW target")]
    InvalidPow,
    #[error("invalid target for height {height}")]
    InvalidTarget { height: u64 },
    #[error("block timestamp not greater than median-time-past")]
    TimestampTooOld,
    #[error("block timestamp too far in the future")]
    TimestampTooFuture,
    #[error("merkle root mismatch: {0}")]
    MerkleMismatch(#[from] MerkleError),
    #[error("coinbase validation failed: {0}")]
    Coinbase(#[from] TxError),
    #[error("transaction {index} failed validation: {source}", index = .index)]
    Transaction {
        index: usize,
        #[source]
        source: TxError,
    },
    #[error("total supply cap exceeded")]
    SupplyCapExceeded,
    #[error("amount error: {0}")]
    Amount(#[from] AmountError),
    #[error("coinbase reward mismatch: expected {expected}, got {got}")]
    RewardMismatch { expected: Amount, got: Amount },
    #[error("orphan block (parent not found)")]
    Orphan,
    #[error("reorg exceeds maximum depth {0}")]
    ReorgTooDeep(u64),
    #[error("no common ancestor between chains")]
    NoCommonAncestor,
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<String> for ConsensusError {
    fn from(s: String) -> Self {
        Self::Storage(s)
    }
}
