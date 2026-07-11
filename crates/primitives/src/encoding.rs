//! Canonical binary encoding for commitment inputs.
//!
//! This encoding is intentionally independent from serde transport formats.

use alloy_primitives::{B256, U256};

/// Values that can be encoded into GhostPool's canonical commitment format.
pub trait CanonicalEncode {
    /// Append the canonical encoding to `out`.
    fn encode(&self, out: &mut Vec<u8>);

    /// Return this value's canonical bytes.
    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// Encode a `u8`.
#[inline]
pub fn encode_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

/// Encode a `u16` as big-endian bytes.
#[inline]
pub fn encode_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Encode a `u64` as big-endian bytes.
#[inline]
pub fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Encode a `U256` as exactly 32 big-endian bytes.
#[inline]
pub fn encode_u256(out: &mut Vec<u8>, value: U256) {
    out.extend_from_slice(&value.to_be_bytes::<32>());
}

/// Encode a `B256` as its raw bytes.
#[inline]
pub fn encode_b256(out: &mut Vec<u8>, value: B256) {
    out.extend_from_slice(value.as_slice());
}

/// Encode bytes as `u32_be_len || bytes`.
pub fn encode_bytes(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).expect("canonical byte string too large");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

impl CanonicalEncode for u8 {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u8(out, *self);
    }
}

impl CanonicalEncode for u16 {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u16(out, *self);
    }
}

impl CanonicalEncode for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u64(out, *self);
    }
}

impl CanonicalEncode for U256 {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u256(out, *self);
    }
}

impl CanonicalEncode for B256 {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_b256(out, *self);
    }
}

impl CanonicalEncode for [u8] {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, self);
    }
}

impl CanonicalEncode for Vec<u8> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, self);
    }
}

impl CanonicalEncode for bytes::Bytes {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_bytes_prefixes_u32_length() {
        let mut out = Vec::new();
        encode_bytes(&mut out, &[0xAA, 0xBB]);
        assert_eq!(out, vec![0, 0, 0, 2, 0xAA, 0xBB]);
    }

    #[test]
    fn encode_u256_is_32_bytes() {
        let mut out = Vec::new();
        encode_u256(&mut out, U256::from(1));
        assert_eq!(out.len(), 32);
        assert_eq!(out[31], 1);
    }

    /// Minimal inverse of the `u32_be_len || bytes` framing, used only to state
    /// the round-trip and injectivity properties below.
    fn decode_length_prefixed(input: &[u8]) -> Option<(Vec<u8>, &[u8])> {
        let (len_bytes, rest) = input.split_first_chunk::<4>()?;
        let len = u32::from_be_bytes(*len_bytes) as usize;
        if rest.len() < len {
            return None;
        }
        let (value, tail) = rest.split_at(len);
        Some((value.to_vec(), tail))
    }

    proptest::proptest! {
        // The length-prefixed byte framing every commitment input relies on must
        // round-trip and be self-delimiting: decoding recovers the exact value
        // and leaves the following bytes untouched.
        #[test]
        fn encode_bytes_round_trips_and_is_self_delimiting(
            value in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
            trailer in proptest::collection::vec(proptest::num::u8::ANY, 0..16),
        ) {
            let mut out = Vec::new();
            encode_bytes(&mut out, &value);
            out.extend_from_slice(&trailer);

            let (decoded, tail) = decode_length_prefixed(&out).expect("framing decodes");
            proptest::prop_assert_eq!(decoded, value);
            proptest::prop_assert_eq!(tail, trailer.as_slice());
        }

        // Distinct byte strings never share a framed encoding (injectivity of the
        // framing, which underpins commitment binding).
        #[test]
        fn encode_bytes_is_injective(
            a in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
            b in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
        ) {
            let (mut ea, mut eb) = (Vec::new(), Vec::new());
            encode_bytes(&mut ea, &a);
            encode_bytes(&mut eb, &b);
            proptest::prop_assert_eq!(ea == eb, a == b);
        }

        // Fixed-width integer encoders never panic and produce their declared
        // widths for arbitrary inputs.
        #[test]
        fn integer_encoders_have_fixed_widths(v64 in proptest::num::u64::ANY, v16 in proptest::num::u16::ANY) {
            let (mut o64, mut o16, mut o256) = (Vec::new(), Vec::new(), Vec::new());
            encode_u64(&mut o64, v64);
            encode_u16(&mut o16, v16);
            encode_u256(&mut o256, U256::from(v64));
            proptest::prop_assert_eq!(o64.len(), 8);
            proptest::prop_assert_eq!(o16.len(), 2);
            proptest::prop_assert_eq!(o256.len(), 32);
        }
    }
}
