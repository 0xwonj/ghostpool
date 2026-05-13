//! Commitment newtypes for the active wire protocol.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use crate::encoding::{CanonicalEncode, encode_b256};

macro_rules! b256_newtype {
    ($name:ident, $display:literal) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct $name(B256);

        impl $name {
            /// Create from raw bytes.
            #[inline]
            pub const fn from_raw(bytes: B256) -> Self {
                Self(bytes)
            }

            /// Get the underlying bytes.
            #[inline]
            pub const fn as_bytes(&self) -> &B256 {
                &self.0
            }

            /// Get the underlying bytes as a slice.
            #[inline]
            pub fn as_slice(&self) -> &[u8] {
                self.0.as_slice()
            }

            /// Convert into the underlying bytes.
            #[inline]
            pub const fn into_inner(self) -> B256 {
                self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.as_slice()
            }
        }

        impl From<$name> for B256 {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl CanonicalEncode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                encode_b256(out, self.0);
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!($display, "({})"), self.0)
            }
        }
    };
}

b256_newtype!(PayloadCommitment, "PayloadCommitment");
b256_newtype!(CiphertextCommitment, "CiphertextCommitment");
b256_newtype!(PublicMetaCommitment, "PublicMetaCommitment");
b256_newtype!(ProtocolHash, "ProtocolHash");
b256_newtype!(TxCommit, "TxCommit");
