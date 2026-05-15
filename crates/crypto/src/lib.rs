//! Cryptographic nullifier primitives for GhostPool.
//!
//! This crate owns the secp256k1 slot-nullifier relation and plaintext DLEQ
//! certificate machinery. Wire commitments live in `ghostpool-commitments` and
//! public input containers remain in `ghostpool-primitives`.

mod dleq;
mod encryption_binding;
mod error;
mod nullifier;

pub use dleq::DLEQ_DST;
#[cfg(any(test, feature = "test-utils"))]
pub use dleq::prove_dleq_with_nonce;
pub use dleq::{
    DleqProof, DleqStatement, PlaintextNullifierCertificate, dleq_statement, prove_dleq,
    verify_dleq,
};
pub use encryption_binding::{
    ECIES_NONCE_LEN, ECIES_TRANSCRIPT_LEN, EciesTranscript,
    SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID, ecies_decrypt, ecies_encrypt,
    ecies_key_provider_id, ecies_transcript, parse_ecies_transcript, verify_ecies_binding,
};
pub use error::CryptoError;
pub use nullifier::{
    CompressedSec1Point, H2C_DST, H2C_SUITE, NullifierH2cSuite, ResolvedNullifierH2cSuite,
    Rfc9380Secp256k1Sha256V1, SLOT_DOMAIN, SigningScalar, SlotBase, SlotId, SlotNullifierGamma,
    derive_gamma, encode_slot, resolve_nullifier_h2c_suite,
};
