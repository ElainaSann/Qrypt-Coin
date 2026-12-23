//! Persistent embedded storage (`redb`) with explicit schema versioning.
//!
//! Consensus objects (blocks) are stored in their canonical versioned binary encoding.
//! Metadata tables (chain state, block metadata, undo records, UTXOs) use JSON for
//! forward-compatible schema evolution; none of these are hashed for consensus.

use qrypt_consensus::ConsensusError;
use qrypt_consensus::backend::{BlockMeta, BlockUndo, ChainBackend, ChainState, CommitOp, UtxoKey};
use qrypt_core::Hash;
use qrypt_core::block::Block;
use qrypt_core::params::{DB_SCHEMA_VERSION, Params};
use qrypt_core::transaction::Utxo;
use qrypt_crypto::codec::Decode;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::path::Path;
use std::sync::Arc;

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta_v1");
const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks_v1");
const METAS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_meta_v1");
const UNDOS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_undo_v1");
const MAIN: TableDefinition<u64, &[u8]> = TableDefinition::new("main_chain_v1");
const UTXOS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos_v1");
const MEMPOOL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mempool_v1");

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("redb error: {0}")]
    Redb(#[from] redb::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database schema version {found} is incompatible with {expected}")]
    SchemaVersion { found: u32, expected: u32 },
    #[error("database network {found} does not match configured network {expected}")]
    NetworkMismatch { found: String, expected: String },
    #[error("corrupt value: {0}")]
    Corrupt(String),
}

impl From<redb::DatabaseError> for StorageError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Redb(e.into())
    }
}
impl From<redb::TableError> for StorageError {
    fn from(e: redb::TableError) -> Self {
        Self::Redb(e.into())
    }
}
impl From<redb::StorageError> for StorageError {
    fn from(e: redb::StorageError) -> Self {
        Self::Redb(e.into())
    }
}
impl From<redb::TransactionError> for StorageError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Redb(e.into())
    }
}
impl From<redb::CommitError> for StorageError {
    fn from(e: redb::CommitError) -> Self {
        Self::Redb(e.into())
    }
}
impl From<redb::CursorError> for StorageError {
    fn from(e: redb::CursorError) -> Self {
        Self::Redb(e.into())
    }
}

impl From<StorageError> for ConsensusError {
    fn from(e: StorageError) -> Self {
        ConsensusError::Storage(e.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct RedbStore {
    db: Arc<Database>,
}

impl RedbStore {
    /// Open or create a versioned QRYPT database at `path`.
    pub fn open(path: impl AsRef<Path>, params: &Params) -> Result<Self, StorageError> {
        let db = Database::create(path)?;
        let txn = db.begin_write()?;
        {
            // Ensure all tables exist.
            let _ = txn.open_table(META)?;
            let _ = txn.open_table(BLOCKS)?;
            let _ = txn.open_table(METAS)?;
            let _ = txn.open_table(UNDOS)?;
            let _ = txn.open_table(MAIN)?;
            let _ = txn.open_table(UTXOS)?;
            let _ = txn.open_table(MEMPOOL)?;

            let mut meta = txn.open_table(META)?;
            let version_bytes = DB_SCHEMA_VERSION.to_le_bytes();
            if let Some(existing) = meta.get("schema_version")? {
                let found = u32::from_le_bytes(
                    existing
                        .value()
                        .try_into()
                        .map_err(|_| StorageError::Corrupt("schema_version".into()))?,
                );
                if found != DB_SCHEMA_VERSION {
                    return Err(StorageError::SchemaVersion {
                        found,
                        expected: DB_SCHEMA_VERSION,
                    });
                }
            } else {
                meta.insert("schema_version", version_bytes.as_slice())?;
            }
            let expected_net = params.network.as_str();
            if let Some(existing) = meta.get("network")? {
                let found = std::str::from_utf8(existing.value())
                    .map_err(|_| StorageError::Corrupt("network".into()))?;
                if found != expected_net {
                    return Err(StorageError::NetworkMismatch {
                        found: found.to_string(),
                        expected: expected_net.to_string(),
                    });
                }
            } else {
                meta.insert("network", expected_net.as_bytes())?;
            }
        }
        txn.commit()?;
        Ok(Self { db: Arc::new(db) })
    }

    pub fn database(&self) -> Arc<Database> {
        self.db.clone()
    }

    /// Persist unconfirmed transactions atomically (separate from consensus state).
    pub fn replace_mempool(&self, txs: &[(Hash, Vec<u8>)]) -> Result<(), StorageError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(MEMPOOL)?;
            let existing: Vec<Vec<u8>> = table
                .iter()?
                .map(|e| e.map(|(k, _)| k.value().to_vec()))
                .collect::<Result<_, _>>()?;
            for key in existing {
                table.remove(key.as_slice())?;
            }
            for (hash, bytes) in txs {
                table.insert(hash.as_slice(), bytes.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    pub fn load_mempool(&self) -> Result<Vec<(Hash, Vec<u8>)>, StorageError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(MEMPOOL)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (k, v) = entry?;
            let hash: Hash = k
                .value()
                .try_into()
                .map_err(|_| StorageError::Corrupt("mempool key".into()))?;
            out.push((hash, v.value().to_vec()));
        }
        Ok(out)
    }
}

fn utxo_key(key: &UtxoKey) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..32].copy_from_slice(&key.0);
    out[32..36].copy_from_slice(&key.1.to_le_bytes());
    out
}

fn parse_utxo_key(bytes: &[u8]) -> Result<UtxoKey, StorageError> {
    if bytes.len() != 36 {
        return Err(StorageError::Corrupt("utxo key".into()));
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[0..32]);
    let idx = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    Ok((hash, idx))
}

impl ChainBackend for RedbStore {
    fn get_block(&self, hash: &Hash) -> Result<Option<Block>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(BLOCKS).map_err(StorageError::from)?;
        match table.get(hash.as_slice()).map_err(StorageError::from)? {
            Some(v) => Ok(Some(
                Block::from_bytes(v.value()).map_err(|e| StorageError::Corrupt(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    fn get_meta(&self, hash: &Hash) -> Result<Option<BlockMeta>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(METAS).map_err(StorageError::from)?;
        match table.get(hash.as_slice()).map_err(StorageError::from)? {
            Some(v) => Ok(Some(
                serde_json::from_slice(v.value()).map_err(StorageError::from)?,
            )),
            None => Ok(None),
        }
    }

    fn get_undo(&self, hash: &Hash) -> Result<Option<BlockUndo>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(UNDOS).map_err(StorageError::from)?;
        match table.get(hash.as_slice()).map_err(StorageError::from)? {
            Some(v) => Ok(Some(
                serde_json::from_slice(v.value()).map_err(StorageError::from)?,
            )),
            None => Ok(None),
        }
    }

    fn get_main_hash(&self, height: u64) -> Result<Option<Hash>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(MAIN).map_err(StorageError::from)?;
        match table.get(height).map_err(StorageError::from)? {
            Some(v) => {
                Ok(Some(v.value().try_into().map_err(|_| {
                    StorageError::Corrupt("main chain hash".into())
                })?))
            }
            None => Ok(None),
        }
    }

    fn get_state(&self) -> Result<Option<ChainState>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(META).map_err(StorageError::from)?;
        match table.get("state").map_err(StorageError::from)? {
            Some(v) => Ok(Some(
                serde_json::from_slice(v.value()).map_err(StorageError::from)?,
            )),
            None => Ok(None),
        }
    }

    fn all_metas(&self) -> Result<Vec<(Hash, BlockMeta)>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(METAS).map_err(StorageError::from)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(StorageError::from)? {
            let (k, v) = entry.map_err(StorageError::from)?;
            let hash: Hash = k
                .value()
                .try_into()
                .map_err(|_| StorageError::Corrupt("block meta key".into()))?;
            let meta: BlockMeta = serde_json::from_slice(v.value()).map_err(StorageError::from)?;
            out.push((hash, meta));
        }
        Ok(out)
    }

    fn all_utxos(&self) -> Result<Vec<(UtxoKey, Utxo)>, ConsensusError> {
        let txn = self.db.begin_read().map_err(StorageError::from)?;
        let table = txn.open_table(UTXOS).map_err(StorageError::from)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(StorageError::from)? {
            let (k, v) = entry.map_err(StorageError::from)?;
            out.push((
                parse_utxo_key(k.value())?,
                serde_json::from_slice(v.value()).map_err(StorageError::from)?,
            ));
        }
        Ok(out)
    }

    fn commit(&self, ops: Vec<CommitOp>) -> Result<(), ConsensusError> {
        let txn = self.db.begin_write().map_err(StorageError::from)?;
        {
            let mut blocks = txn.open_table(BLOCKS).map_err(StorageError::from)?;
            let mut metas = txn.open_table(METAS).map_err(StorageError::from)?;
            let mut undos = txn.open_table(UNDOS).map_err(StorageError::from)?;
            let mut main = txn.open_table(MAIN).map_err(StorageError::from)?;
            let mut utxos = txn.open_table(UTXOS).map_err(StorageError::from)?;
            let mut meta = txn.open_table(META).map_err(StorageError::from)?;
            for op in ops {
                match op {
                    CommitOp::PutBlock {
                        block,
                        meta: bm,
                        undo,
                    } => {
                        let h = block.hash();
                        let meta_json = serde_json::to_vec(&bm).map_err(StorageError::from)?;
                        let undo_json = serde_json::to_vec(&undo).map_err(StorageError::from)?;
                        blocks
                            .insert(h.as_slice(), block.to_bytes().as_slice())
                            .map_err(StorageError::from)?;
                        metas
                            .insert(h.as_slice(), meta_json.as_slice())
                            .map_err(StorageError::from)?;
                        undos
                            .insert(h.as_slice(), undo_json.as_slice())
                            .map_err(StorageError::from)?;
                    }
                    CommitOp::SetMainHash { height, hash } => {
                        main.insert(height, hash.as_slice())
                            .map_err(StorageError::from)?;
                    }
                    CommitOp::DeleteMainHash { height } => {
                        main.remove(height).map_err(StorageError::from)?;
                    }
                    CommitOp::PutUtxo { key, utxo } => {
                        let k = utxo_key(&key);
                        let v = serde_json::to_vec(&utxo).map_err(StorageError::from)?;
                        utxos
                            .insert(k.as_slice(), v.as_slice())
                            .map_err(StorageError::from)?;
                    }
                    CommitOp::DeleteUtxo { key } => {
                        let k = utxo_key(&key);
                        utxos.remove(k.as_slice()).map_err(StorageError::from)?;
                    }
                    CommitOp::SetState(state) => {
                        let v = serde_json::to_vec(&state).map_err(StorageError::from)?;
                        meta.insert("state", v.as_slice())
                            .map_err(StorageError::from)?;
                    }
                }
            }
        }
        txn.commit().map_err(StorageError::from)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrypt_consensus::Consensus;
    use qrypt_core::amount::Amount;
    use qrypt_core::block::{BlockHeader, HEADER_VERSION};
    use qrypt_core::genesis::genesis_block;
    use qrypt_core::merkle::merkle_root;
    use qrypt_core::target::meets_target;
    use qrypt_core::transaction::make_coinbase;

    #[test]
    fn blockchain_persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!("qrypt-storage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = Params::regtest();
        let genesis = genesis_block(&params);

        {
            let store = Arc::new(RedbStore::open(&path, &params).unwrap());
            let consensus = Consensus::open(store.clone(), params.clone()).unwrap();
            assert_eq!(consensus.tip(), genesis.hash);
            let cb = make_coinbase(1, Amount(50 * qrypt_core::COIN), [9u8; 32], [1u8; 32]);
            let header = BlockHeader {
                version: HEADER_VERSION,
                prev_hash: genesis.hash,
                merkle_root: merkle_root(&[cb.tx_hash()]),
                timestamp: params.genesis_timestamp + 10,
                target: params.pow_limit.to_big_endian(),
                nonce: 0,
            };
            let mut block = Block {
                header,
                transactions: vec![cb],
            };
            while !meets_target(&block.hash(), &block.header.target) {
                block.header.nonce += 1;
            }
            let res = consensus.accept_block(&block).unwrap();
            assert!(matches!(
                res,
                qrypt_consensus::AcceptResult::Extended { height: 1, .. }
            ));
            let block_hash = block.hash();
            assert!(store.get_block(&block_hash).unwrap().is_some());
            assert_eq!(store.get_main_hash(1).unwrap(), Some(block_hash));
        }

        {
            let store = Arc::new(RedbStore::open(&path, &params).unwrap());
            let consensus = Consensus::open(store.clone(), params.clone()).unwrap();
            assert_eq!(consensus.height(), 1);
            let block = consensus.block_by_height(1).unwrap().unwrap();
            assert_eq!(block.header.prev_hash, genesis.hash);
            assert_eq!(consensus.utxo_snapshot().len(), 1);
            assert_eq!(consensus.state().total_minted, 100 * qrypt_core::COIN);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_incompatible_schema_version() {
        let dir = std::env::temp_dir().join(format!("qrypt-schema-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = Params::regtest();
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut t = txn.open_table(META).unwrap();
                t.insert(
                    "schema_version",
                    (DB_SCHEMA_VERSION + 1).to_le_bytes().as_slice(),
                )
                .unwrap();
            }
            txn.commit().unwrap();
        }
        assert!(matches!(
            RedbStore::open(&path, &params),
            Err(StorageError::SchemaVersion { .. })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
