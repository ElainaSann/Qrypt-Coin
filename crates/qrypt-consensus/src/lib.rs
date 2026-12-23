//! Consensus engine: deterministic UTXO state, full block validation, fork choice and reorgs.

pub mod backend;
pub mod engine;
pub mod error;
pub mod validation;

pub use backend::{
    BlockMeta, BlockUndo, ChainBackend, ChainState, CommitOp, MemoryBackend, UtxoKey,
};
pub use engine::{AcceptResult, Consensus};
pub use error::ConsensusError;
pub use validation::{
    BlockContext, MapUtxoView, UtxoOverlay, ValidatedBlock, expected_target, validate_block,
};

#[cfg(test)]
mod tests;
