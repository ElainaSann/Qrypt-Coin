//! SHA3-256 Merkle tree over transaction hashes (duplicate-last odd-level rule).

use crate::{Hash, sha3_256};
use thiserror::Error;

pub const ZERO_HASH: Hash = [0u8; 32];

fn parent(left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(left);
    buf[32..64].copy_from_slice(right);
    sha3_256(&buf)
}

/// Compute the Merkle root of `leaves`. Empty input yields `ZERO_HASH`.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return ZERO_HASH;
    }
    let mut level: Vec<Hash> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| parent(&pair[0], &pair[1]))
            .collect();
    }
    level[0]
}

/// Merkle inclusion proof: sibling hashes from leaf to root, with left/right positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub siblings: Vec<(Hash, bool)>, // (sibling_hash, sibling_is_right)
}

pub fn merkle_proof(leaves: &[Hash], index: usize) -> Option<MerkleProof> {
    if index >= leaves.len() || leaves.is_empty() {
        return None;
    }
    let mut level: Vec<Hash> = leaves.to_vec();
    let mut pos = index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let sibling = if pos.is_multiple_of(2) {
            level[pos + 1]
        } else {
            level[pos - 1]
        };
        siblings.push((sibling, pos.is_multiple_of(2)));
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| parent(&pair[0], &pair[1]))
            .collect();
        pos /= 2;
    }
    Some(MerkleProof { siblings })
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MerkleError {
    #[error("invalid merkle proof")]
    InvalidProof,
}

pub fn verify_merkle_proof(
    leaf: Hash,
    index: usize,
    root: Hash,
    proof: &MerkleProof,
) -> Result<(), MerkleError> {
    let mut current = leaf;
    let mut pos = index;
    for (sibling, sibling_is_right) in &proof.siblings {
        current = if *sibling_is_right {
            debug_assert!(pos.is_multiple_of(2));
            parent(&current, sibling)
        } else {
            debug_assert!(!pos.is_multiple_of(2));
            parent(sibling, &current)
        };
        pos /= 2;
    }
    if current == root {
        Ok(())
    } else {
        Err(MerkleError::InvalidProof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn odd_and_even_roots() {
        let a = sha3_256(b"a");
        let b = sha3_256(b"b");
        let c = sha3_256(b"c");
        assert_eq!(merkle_root(&[]), ZERO_HASH);
        assert_eq!(merkle_root(&[a]), a);
        assert_eq!(merkle_root(&[a, b]), parent(&a, &b));
        assert_eq!(
            merkle_root(&[a, b, c]),
            parent(&parent(&a, &b), &parent(&c, &c))
        );
    }

    proptest! {
        #[test]
        fn proofs_verify_for_all_leaves(n in 1usize..32, i in 0usize..32) {
            let leaves: Vec<Hash> = (0..n).map(|k| sha3_256(&k.to_le_bytes())).collect();
            let root = merkle_root(&leaves);
            let idx = i % n;
            let proof = merkle_proof(&leaves, idx).unwrap();
            prop_assert!(verify_merkle_proof(leaves[idx], idx, root, &proof).is_ok());
            let mut bad = leaves[idx];
            bad[0] ^= 1;
            prop_assert_eq!(verify_merkle_proof(bad, idx, root, &proof), Err(MerkleError::InvalidProof));
        }
    }
}
