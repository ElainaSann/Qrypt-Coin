//! Deterministic consensus data structures and parameters. No I/O, no randomness, no floats.

pub mod amount;
pub mod block;
pub mod genesis;
pub mod merkle;
pub mod params;
pub mod target;
pub mod transaction;

pub use amount::{Amount, COIN, MAX_SUPPLY};
pub use block::{BLOCK_FORMAT_VERSION, Block, BlockHeader, HEADER_SIZE};
pub use genesis::{GenesisBlock, genesis_block};
pub use merkle::{MerkleError, merkle_proof, merkle_root, verify_merkle_proof};
pub use params::{PROTOCOL_VERSION, Params};
pub use qrypt_crypto::{Address, Hash, NetworkKind, sha3_256, sha3_256d};
pub use target::{
    MAX_POW_TARGET, block_work, difficulty, meets_target, retarget_target, u256_to_target,
};
pub use transaction::{
    Coinbase, TX_FORMAT_VERSION, Transaction, TransactionInput, TransactionOutput, TxIn, TxOut,
    Utxo,
};
