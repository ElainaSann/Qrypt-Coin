//! Storage abstraction used by the consensus engine.
//!
//! Consensus never depends directly on a database implementation; tests use an in-memory backend.

use crate::error::ConsensusError;
use primitive_types::U256;
use qrypt_core::Hash;
use qrypt_core::block::Block;
use qrypt_core::transaction::Utxo;
use serde::{Deserialize, Serialize};

/// Metadata committed for every valid block (including side branches).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMeta {
    pub height: u64,
    /// Cumulative proof of work from genesis up to and including this block.
    pub cumulative_work: U256,
    /// Total QRT minted up to and including this block's coinbase subsidy.
    pub total_minted: u64,
    pub timestamp: u64,
    pub target: Hash,
}

/// Undo information required to disconnect a block during a reorg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndo {
    /// UTXOs consumed by the block's transactions (in input order).
    pub spent: Vec<((Hash, u32), Utxo)>,
    /// Output keys created by the block's transactions.
    pub added: Vec<(Hash, u32)>,
}

/// Snapshot of the active chain tip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainState {
    pub tip: Hash,
    pub height: u64,
    pub total_minted: u64,
    pub cumulative_work: U256,
}

/// Atomic commit operations. A backend must apply all operations in a single transaction.
#[derive(Debug, Clone)]
pub enum CommitOp {
    PutBlock {
        block: Block,
        meta: BlockMeta,
        undo: BlockUndo,
    },
    SetMainHash {
        height: u64,
        hash: Hash,
    },
    DeleteMainHash {
        height: u64,
    },
    PutUtxo {
        key: (Hash, u32),
        utxo: Utxo,
    },
    DeleteUtxo {
        key: (Hash, u32),
    },
    SetState(ChainState),
}

pub type UtxoKey = (Hash, u32);

pub trait ChainBackend: Send + Sync {
    fn get_block(&self, hash: &Hash) -> Result<Option<Block>, ConsensusError>;
    fn get_meta(&self, hash: &Hash) -> Result<Option<BlockMeta>, ConsensusError>;
    fn get_undo(&self, hash: &Hash) -> Result<Option<BlockUndo>, ConsensusError>;
    fn get_main_hash(&self, height: u64) -> Result<Option<Hash>, ConsensusError>;
    fn get_state(&self) -> Result<Option<ChainState>, ConsensusError>;
    fn all_metas(&self) -> Result<Vec<(Hash, BlockMeta)>, ConsensusError>;
    fn all_utxos(&self) -> Result<Vec<(UtxoKey, Utxo)>, ConsensusError>;
    fn commit(&self, ops: Vec<CommitOp>) -> Result<(), ConsensusError>;
}

/// In-memory backend used in unit tests (and as reference semantics for redb).
#[derive(Debug, Default)]
pub struct MemoryBackend {
    pub blocks: std::sync::RwLock<std::collections::HashMap<Hash, Block>>,
    pub metas: std::sync::RwLock<std::collections::HashMap<Hash, BlockMeta>>,
    pub undos: std::sync::RwLock<std::collections::HashMap<Hash, BlockUndo>>,
    pub main: std::sync::RwLock<std::collections::BTreeMap<u64, Hash>>,
    pub utxos: std::sync::RwLock<std::collections::HashMap<UtxoKey, Utxo>>,
    pub state: std::sync::RwLock<Option<ChainState>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ChainBackend for MemoryBackend {
    fn get_block(&self, hash: &Hash) -> Result<Option<Block>, ConsensusError> {
        Ok(self.blocks.read().unwrap().get(hash).cloned())
    }

    fn get_meta(&self, hash: &Hash) -> Result<Option<BlockMeta>, ConsensusError> {
        Ok(self.metas.read().unwrap().get(hash).cloned())
    }

    fn get_undo(&self, hash: &Hash) -> Result<Option<BlockUndo>, ConsensusError> {
        Ok(self.undos.read().unwrap().get(hash).cloned())
    }

    fn get_main_hash(&self, height: u64) -> Result<Option<Hash>, ConsensusError> {
        Ok(self.main.read().unwrap().get(&height).copied())
    }

    fn get_state(&self) -> Result<Option<ChainState>, ConsensusError> {
        Ok(self.state.read().unwrap().clone())
    }

    fn all_metas(&self) -> Result<Vec<(Hash, BlockMeta)>, ConsensusError> {
        Ok(self
            .metas
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect())
    }

    fn all_utxos(&self) -> Result<Vec<(UtxoKey, Utxo)>, ConsensusError> {
        Ok(self
            .utxos
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect())
    }

    fn commit(&self, ops: Vec<CommitOp>) -> Result<(), ConsensusError> {
        let mut blocks = self.blocks.write().unwrap();
        let mut metas = self.metas.write().unwrap();
        let mut undos = self.undos.write().unwrap();
        let mut main = self.main.write().unwrap();
        let mut utxos = self.utxos.write().unwrap();
        let mut state = self.state.write().unwrap();
        for op in ops {
            match op {
                CommitOp::PutBlock { block, meta, undo } => {
                    let h = block.hash();
                    blocks.insert(h, block);
                    metas.insert(h, meta);
                    undos.insert(h, undo);
                }
                CommitOp::SetMainHash { height, hash } => {
                    main.insert(height, hash);
                }
                CommitOp::DeleteMainHash { height } => {
                    main.remove(&height);
                }
                CommitOp::PutUtxo { key, utxo } => {
                    utxos.insert(key, utxo);
                }
                CommitOp::DeleteUtxo { key } => {
                    utxos.remove(&key);
                }
                CommitOp::SetState(s) => *state = Some(s),
            }
        }
        Ok(())
    }
}
