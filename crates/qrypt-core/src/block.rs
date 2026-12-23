//! Block header and block structures with deterministic canonical encoding.

use crate::merkle::merkle_root;
use crate::transaction::Transaction;
use crate::{Hash, sha3_256};
use qrypt_crypto::codec::{CodecError, Decode, Encode, Reader, put_u16, put_u32, put_u64};
use serde::{Deserialize, Serialize};

pub const BLOCK_FORMAT_VERSION: u16 = 1;
pub const HEADER_VERSION: u32 = 1;
/// 4 + 32 + 32 + 8 + 32 + 8 = 116 bytes.
pub const HEADER_SIZE: usize = 116;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub prev_hash: Hash,
    pub merkle_root: Hash,
    pub timestamp: u64,
    /// Big-endian 256-bit PoW target.
    pub target: Hash,
    pub nonce: u64,
}

impl Encode for BlockHeader {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put_u32(out, self.version);
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.merkle_root);
        put_u64(out, self.timestamp);
        out.extend_from_slice(&self.target);
        put_u64(out, self.nonce);
    }
}

impl Decode for BlockHeader {
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: r.u32()?,
            prev_hash: r.hash()?,
            merkle_root: r.hash()?,
            timestamp: r.u64()?,
            target: r.hash()?,
            nonce: r.u64()?,
        })
    }
}

impl BlockHeader {
    /// SHA3-256 of the canonical 116-byte header; this is the PoW hash and block ID.
    pub fn hash(&self) -> Hash {
        sha3_256(&self.to_bytes())
    }

    pub fn block_id(&self) -> String {
        qrypt_crypto::to_hex(&self.hash())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    pub fn block_id(&self) -> String {
        self.header.block_id()
    }

    pub fn prev_hash(&self) -> Hash {
        self.header.prev_hash
    }

    pub fn coinbase(&self) -> Option<&Transaction> {
        self.transactions.first().filter(|tx| tx.is_coinbase())
    }

    pub fn computed_merkle_root(&self) -> Hash {
        merkle_root(
            &self
                .transactions
                .iter()
                .map(Transaction::tx_hash)
                .collect::<Vec<_>>(),
        )
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn size_bytes(&self) -> usize {
        self.to_bytes().len()
    }
}

impl Encode for Block {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put_u16(out, BLOCK_FORMAT_VERSION);
        self.header.encode_into(out);
        put_u32(out, self.transactions.len() as u32);
        for tx in &self.transactions {
            tx.encode_into(out);
        }
    }
}

impl Decode for Block {
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        if version != BLOCK_FORMAT_VERSION {
            return Err(CodecError::InvalidValue("unsupported block format version"));
        }
        let header = BlockHeader::decode_from(r)?;
        let count = r.u32()?;
        if count > 4_096 {
            return Err(CodecError::LengthLimit {
                len: count as usize,
                limit: 4_096,
            });
        }
        let mut transactions = Vec::with_capacity(count as usize);
        for _ in 0..count {
            transactions.push(Transaction::decode_from(r)?);
        }
        Ok(Self {
            header,
            transactions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amount::Amount;
    use crate::transaction::make_coinbase;

    #[test]
    fn header_size_and_block_roundtrip() {
        let header = BlockHeader {
            version: 1,
            prev_hash: [0u8; 32],
            merkle_root: [1u8; 32],
            timestamp: 1_700_000_000,
            target: [
                0x00, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
            ],
            nonce: 42,
        };
        assert_eq!(header.to_bytes().len(), HEADER_SIZE);
        let cb = make_coinbase(1, Amount(5_000_000_000), [2u8; 32], [3u8; 32]);
        let block = Block {
            header,
            transactions: vec![cb.clone()],
        };
        assert_eq!(block.computed_merkle_root(), cb.tx_hash());
        assert_eq!(Block::from_bytes(&block.to_bytes()).unwrap(), block);
    }
}
