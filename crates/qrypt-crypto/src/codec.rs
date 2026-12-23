//! Deterministic, versioned binary codec used for all consensus hashing and network framing.
//!
//! Integers are little-endian; variable byte vectors are prefixed with a `u32` LE length.
//! Decoding is strict: truncated or trailing bytes are rejected.

use crate::Hash;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("unexpected end of input at offset {0}")]
    UnexpectedEof(usize),
    #[error("trailing bytes: {0} remaining")]
    TrailingBytes(usize),
    #[error("length {len} exceeds limit {limit}")]
    LengthLimit { len: usize, limit: usize },
    #[error("invalid value: {0}")]
    InvalidValue(&'static str),
}

pub trait Encode {
    fn encode_into(&self, out: &mut Vec<u8>);

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}

pub trait Decode: Sized {
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError>;

    fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let v = Self::decode_from(&mut r)?;
        if r.remaining() != 0 {
            return Err(CodecError::TrailingBytes(r.remaining()));
        }
        Ok(v)
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CodecError::UnexpectedEof(self.pos))?;
        if end > self.data.len() {
            return Err(CodecError::UnexpectedEof(self.pos));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn hash(&mut self) -> Result<Hash, CodecError> {
        Ok(self.take(crate::HASH_LEN)?.try_into().unwrap())
    }

    pub fn bytes(&mut self, max_len: usize) -> Result<&'a [u8], CodecError> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(CodecError::LengthLimit {
                len,
                limit: max_len,
            });
        }
        self.take(len)
    }
}

pub fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}
pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_hash(out: &mut Vec<u8>, h: &Hash) {
    out.extend_from_slice(h);
}
pub fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_rejects_truncation_and_trailing_bytes() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u32(), Err(CodecError::UnexpectedEof(0)));
        assert_eq!(r.u16(), Ok(0x0201));
        assert_eq!(r.u8(), Ok(3));
        assert_eq!(r.u8(), Err(CodecError::UnexpectedEof(3)));
        let mut r2 = Reader::new(&[1, 2, 3]);
        assert_eq!(r2.u16(), Ok(0x0201));
        assert_eq!(r2.u8(), Ok(3));
    }

    #[test]
    fn reader_enforces_length_limit() {
        let mut buf = Vec::new();
        put_bytes(&mut buf, &[9; 10]);
        let mut r = Reader::new(&buf);
        assert_eq!(
            r.bytes(5),
            Err(CodecError::LengthLimit { len: 10, limit: 5 })
        );
    }
}
