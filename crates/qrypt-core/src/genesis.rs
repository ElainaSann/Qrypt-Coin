//! Hardcoded genesis block shared by all nodes of a network.
//!
//! Genesis is PoW-valid against its target and is deterministic across all implementations.
//! Its 50 QRT coinbase output is sent to the provably unspendable hash `[0xff; 32]` and is
//! excluded from the UTXO set; the 50 QRT subsidy is still accounted for in `total_minted`.

use crate::amount::Amount;
use crate::block::{Block, BlockHeader, HEADER_VERSION};
use crate::params::Params;
use crate::transaction::{COINBASE_NULL_HASH, make_coinbase};
use crate::{Hash, NetworkKind, sha3_256d};

pub const GENESIS_COMMITMENT: Hash = [0u8; 32];
pub const UNSPENDABLE_PUBKEY_HASH: Hash = [0xffu8; 32];

#[derive(Debug, Clone)]
pub struct GenesisBlock {
    pub block: Block,
    pub hash: Hash,
}

/// Build the canonical genesis block for `params`.
pub fn genesis_block(params: &Params) -> GenesisBlock {
    let coinbase = make_coinbase(
        0,
        Amount(params.genesis_subsidy),
        UNSPENDABLE_PUBKEY_HASH,
        GENESIS_COMMITMENT,
    );
    let merkle_root = sha3_256d(&coinbase.to_bytes());
    let header = BlockHeader {
        version: HEADER_VERSION,
        prev_hash: COINBASE_NULL_HASH,
        merkle_root,
        timestamp: params.genesis_timestamp,
        target: u256_to_bytes(params.pow_limit),
        nonce: params.genesis_nonce,
    };
    let block = Block {
        header,
        transactions: vec![coinbase],
    };
    let hash = block.hash();
    GenesisBlock { block, hash }
}

fn u256_to_bytes(v: primitive_types::U256) -> Hash {
    v.to_big_endian()
}

impl GenesisBlock {
    pub fn hash_hex(&self) -> String {
        qrypt_crypto::to_hex(&self.hash)
    }
}

/// Network-specific genesis hash (bound into every transaction signing preimage).
pub fn genesis_hash(network: NetworkKind) -> Hash {
    genesis_block(&Params::for_network(network)).hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::meets_target;
    use qrypt_crypto::Decode;

    #[test]
    fn genesis_is_pow_valid_and_deterministic() {
        for network in [
            NetworkKind::Mainnet,
            NetworkKind::Testnet,
            NetworkKind::Regtest,
        ] {
            let params = Params::for_network(network);
            let g = genesis_block(&params);
            assert!(meets_target(&g.hash, &g.block.header.target));
            assert_eq!(g.block.header.merkle_root, g.block.computed_merkle_root());
            assert!(g.block.coinbase().unwrap().is_coinbase());
            assert_eq!(
                g.block.coinbase().unwrap().total_output().unwrap().units(),
                50 * crate::COIN
            );
            assert_eq!(g.hash, genesis_hash(network));
            assert_eq!(Block::from_bytes(&g.block.to_bytes()).unwrap(), g.block);
        }
    }
}
