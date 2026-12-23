//! QRYPT addresses: human-readable prefix + Base58Check(payload + checksum).
//!
//! Format: `<prefix><base58(pubkey_hash[32] || checksum[4])>` where
//! `checksum = SHA3_256(network_byte || pubkey_hash)[0..4]` and
//! `pubkey_hash = SHA3_256(encoded_ML_DSA_65_verifying_key)`.

use crate::{Hash, sha3_256};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Network identifier encoded in the address prefix and checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NetworkKind {
    Mainnet = 0x51, // prefix 'Q'
    Testnet = 0x54, // prefix 'T'
    Regtest = 0x52, // prefix 'R'
}

impl NetworkKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x51 => Some(Self::Mainnet),
            0x54 => Some(Self::Testnet),
            0x52 => Some(Self::Regtest),
            _ => None,
        }
    }

    pub fn prefix(self) -> char {
        match self {
            Self::Mainnet => 'Q',
            Self::Testnet => 'T',
            Self::Regtest => 'R',
        }
    }

    pub fn from_prefix(c: char) -> Option<Self> {
        match c {
            'Q' => Some(Self::Mainnet),
            'T' => Some(Self::Testnet),
            'R' => Some(Self::Regtest),
            _ => None,
        }
    }

    /// Magic value bound into transaction signing preimages.
    pub fn magic(self) -> u32 {
        match self {
            Self::Mainnet => 0x5152_5401,
            Self::Testnet => 0x5451_5202,
            Self::Regtest => 0x5247_5403,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AddressError {
    #[error("invalid base58 address: {0}")]
    Base58(#[from] bs58::decode::Error),
    #[error("invalid address length {0}, expected 1 prefix char + 36 base58-decoded bytes")]
    InvalidLength(usize),
    #[error("unknown address prefix '{0}'")]
    UnknownPrefix(char),
    #[error("address checksum mismatch")]
    ChecksumMismatch,
}

/// A verified QRYPT address. The 32-byte payload is `SHA3_256(encoded_verifying_key)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    pub network: NetworkKind,
    pub pubkey_hash: Hash,
}

impl Address {
    pub fn new(network: NetworkKind, pubkey_hash: Hash) -> Self {
        Self {
            network,
            pubkey_hash,
        }
    }

    /// Derive the address from an encoded ML-DSA verifying key.
    pub fn from_public_key(network: NetworkKind, public_key: &[u8]) -> Self {
        Self::new(network, sha3_256(public_key))
    }

    fn checksum(network: NetworkKind, pubkey_hash: &Hash) -> [u8; 4] {
        let mut pre = [0u8; 33];
        pre[0] = network as u8;
        pre[1..].copy_from_slice(pubkey_hash);
        let digest = sha3_256(&pre);
        [digest[0], digest[1], digest[2], digest[3]]
    }

    /// Encode as a prefixed Base58Check address string.
    fn encoded(&self) -> String {
        let mut raw = [0u8; 36];
        raw[0..32].copy_from_slice(&self.pubkey_hash);
        raw[32..36].copy_from_slice(&Self::checksum(self.network, &self.pubkey_hash));
        format!(
            "{}{}",
            self.network.prefix(),
            bs58::encode(raw).into_string()
        )
    }

    /// Parse and verify an address string, including checksum and network prefix.
    pub fn parse(s: &str) -> Result<Self, AddressError> {
        let mut chars = s.chars();
        let prefix = chars.next().ok_or(AddressError::InvalidLength(0))?;
        let network =
            NetworkKind::from_prefix(prefix).ok_or(AddressError::UnknownPrefix(prefix))?;
        let raw = bs58::decode(chars.as_str()).into_vec()?;
        if raw.len() != 36 {
            return Err(AddressError::InvalidLength(raw.len()));
        }
        let mut pubkey_hash = [0u8; 32];
        pubkey_hash.copy_from_slice(&raw[0..32]);
        let expected = Self::checksum(network, &pubkey_hash);
        if raw[32..36] != expected {
            return Err(AddressError::ChecksumMismatch);
        }
        Ok(Self {
            network,
            pubkey_hash,
        })
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.encoded())
    }
}

impl std::str::FromStr for Address {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    #[test]
    fn address_roundtrip_and_checksum() {
        let kp = KeyPair::generate();
        let addr = Address::from_public_key(NetworkKind::Mainnet, kp.public_key());
        let encoded = addr.to_string();
        assert!(encoded.starts_with('Q'), "address: {encoded}");
        assert_eq!(Address::parse(&encoded).unwrap(), addr);

        let mut bad = bs58::decode(&encoded[1..]).into_vec().unwrap();
        bad[10] ^= 1;
        assert_eq!(
            Address::parse(&format!("Q{}", bs58::encode(bad).into_string())),
            Err(AddressError::ChecksumMismatch)
        );
    }

    #[test]
    fn regtest_and_testnet_prefixes() {
        let kp = KeyPair::generate();
        assert!(
            Address::from_public_key(NetworkKind::Testnet, kp.public_key())
                .to_string()
                .starts_with('T')
        );
        assert!(
            Address::from_public_key(NetworkKind::Regtest, kp.public_key())
                .to_string()
                .starts_with('R')
        );
    }

    #[test]
    fn rejects_invalid_prefixes() {
        assert_eq!(
            Address::parse("Xabc"),
            Err(AddressError::UnknownPrefix('X'))
        );
        assert_eq!(Address::parse(""), Err(AddressError::InvalidLength(0)));
    }
}
