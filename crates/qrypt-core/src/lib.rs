//! Deterministic consensus data structures and parameters. No I/O, no randomness, no floats.

pub mod amount;
pub mod block;
pub mod genesis;
pub mod merkle;
pub mod params;
pub mod target;
pub mod transaction;

pub use amount::{Amount, COIN, MAX_SUPPLY};
pub use block::{Block, BlockHeader, BLOCK_FORMAT_VERSION, HEADER_SIZE};
pub use genesis::{GenesisBlock, genesis_block};
pub use merkle::{merkle_proof, merkle_root, verify_merkle_proof, MerkleError};
pub use params::{Params, PROTOCOL_VERSION};
pub use qrypt_crypto::{Address, Hash, NetworkKind, sha3_256, sha3_256d};
pub use target::{block_work, difficulty, meets_target, retarget_target, u256_to_target, MAX_POW_TARGET};
pub use transaction::{
    Coinbase, Transaction, TransactionInput, TransactionOutput, TxIn, TxOut, Utxo,
    TX_FORMAT_VERSION,
};
