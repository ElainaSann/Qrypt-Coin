//! Consensus-critical cryptographic primitives for QRYPT.
//!
//! Uses only standardized algorithms: SHA3-256 (FIPS 202) and ML-DSA-65 (FIPS 204)
//! via the RustCrypto `sha3` and `ml-dsa` crates.

pub mod address;
pub mod codec;
pub mod keys;

pub use address::{Address, AddressError, NetworkKind};
pub use codec::{CodecError, Decode, Encode, Reader};
pub use keys::{
    CryptoError, KeyPair, ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SEED_LEN, ML_DSA_65_SIG_LEN, Signature,
};

use sha3::{Digest, Sha3_256};

/// Length of a SHA3-256 hash in bytes.
pub const HASH_LEN: usize = 32;
/// Raw 32-byte SHA3-256 digest.
pub type Hash = [u8; HASH_LEN];

/// Compute SHA3-256 (FIPS 202) of `data`.
pub fn sha3_256(data: &[u8]) -> Hash {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Domain-separated double hash used for checksums and commitments.
pub fn sha3_256d(data: &[u8]) -> Hash {
    sha3_256(&sha3_256(data))
}

/// Constant-time-ish equality for 32-byte hashes (no secret data; constant time avoids timing leaks).
pub fn hash_eq(a: &Hash, b: &Hash) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encode bytes as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Decode hex string into bytes.
pub fn from_hex(s: &str) -> Result<Vec<u8>, hex::FromHexError> {
    hex::decode(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sha3_256_known_vector_empty() {
        // FIPS 202 SHA3-256("")
        let expected = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
        assert_eq!(to_hex(&sha3_256(b"")), expected);
    }

    #[test]
    fn sha3_256_known_vector_abc() {
        // FIPS 202 SHA3-256("abc")
        let expected = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
        assert_eq!(to_hex(&sha3_256(b"abc")), expected);
    }

    proptest! {
        #[test]
        fn hash_eq_matches_ordinary_equality(a in any::<Hash>(), b in any::<Hash>()) {
            prop_assert_eq!(hash_eq(&a, &b), a == b);
        }
    }
}
