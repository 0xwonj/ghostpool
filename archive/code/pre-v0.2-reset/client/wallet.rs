//! Wallet — secp256k1 key management and ECDSA-based nullifier derivation.

use alloy_primitives::B256;
use ghostpool_primitives::poseidon2::{digest_to_b256, poseidon2_hash};
use ghostpool_primitives::{
    DomainBinding, NULL_DERIVE_TAG, Nullifier, NullifierWitness, PurposeTag,
};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};
use tracing::warn;
use zeroize::Zeroize;

/// Key management and nullifier derivation for GhostPool users.
///
/// Holds a secp256k1 signing key and tracks the current nonce.
/// Derives nullifiers via ECDSA signature over Poseidon2 message hash.
///
/// ## Nullifier Derivation
///
/// ```text
/// msg = Poseidon2("NULLIFIER", address || nonce)
/// (r, s) = ECDSA_sign(sk, msg)   // RFC 6979 deterministic k
/// nullifier = Poseidon2(NULL_DERIVE_TAG, r || s)
/// ```
pub struct Wallet {
    signing_key: SigningKey,
    address: B256,
    nonce: u64,
    domain: DomainBinding,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        // SigningKey implements Zeroize internally via k256
        let mut dummy = [0u8; 32];
        dummy.zeroize();
    }
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("secret_key", &"[REDACTED]")
            .field("address", &self.address)
            .field("nonce", &self.nonce)
            .field("domain", &self.domain)
            .finish()
    }
}

impl Wallet {
    /// Create a wallet from a seed (arbitrary bytes).
    ///
    /// The seed is hashed to derive a valid 32-byte secp256k1 secret key.
    /// This allows using human-readable test seeds like `b"test_key"`.
    pub fn new(seed: Vec<u8>, domain: DomainBinding) -> Self {
        let key_bytes = derive_secret_key(&seed);
        let signing_key = SigningKey::from_slice(&key_bytes).expect("derived key should be valid");
        let address = eth_address(&signing_key);
        Self {
            signing_key,
            address,
            nonce: 0,
            domain,
        }
    }

    /// Create a wallet from a raw 32-byte secp256k1 secret key.
    ///
    /// The key must be a valid secp256k1 scalar (1 ≤ sk < n).
    pub fn from_raw_key(secret_key: &[u8; 32], domain: DomainBinding) -> Self {
        let signing_key = SigningKey::from_slice(secret_key).expect("invalid secp256k1 secret key");
        let address = eth_address(&signing_key);
        Self {
            signing_key,
            address,
            nonce: 0,
            domain,
        }
    }

    /// Create a wallet with a random secret key.
    #[cfg(feature = "rand")]
    pub fn random(domain: DomainBinding) -> Self {
        let signing_key = SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let address = eth_address(&signing_key);
        Self {
            signing_key,
            address,
            nonce: 0,
            domain,
        }
    }

    /// Get the Ethereum address (as B256 with 12 zero-padded leading bytes).
    pub fn address(&self) -> &B256 {
        &self.address
    }

    /// Get the current nonce.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Set the nonce explicitly.
    pub fn set_nonce(&mut self, nonce: u64) {
        if nonce < self.nonce {
            warn!(
                current = self.nonce,
                new = nonce,
                "nonce regression: setting nonce to a lower value"
            );
        }
        self.nonce = nonce;
    }

    /// Increment the nonce and return the previous value.
    pub fn increment_nonce(&mut self) -> u64 {
        let prev = self.nonce;
        self.nonce = self.nonce.checked_add(1).expect("nonce overflow");
        prev
    }

    /// Derive the nullifier and witness for the current nonce.
    pub fn current_nullifier(&self) -> (Nullifier, NullifierWitness) {
        self.nullifier_at(self.nonce)
    }

    /// Derive the nullifier and witness for a specific nonce.
    pub fn nullifier_at(&self, nonce: u64) -> (Nullifier, NullifierWitness) {
        // Step 1: msg = Poseidon2("NULLIFIER", address || nonce)
        let mut data = Vec::with_capacity(32 + 8);
        data.extend_from_slice(self.address.as_slice());
        data.extend_from_slice(&nonce.to_be_bytes());
        let msg_digest = poseidon2_hash(PurposeTag::Nullifier.domain_tag(), &data);
        let msg_hash = digest_to_b256(&msg_digest);

        // Step 2: (r, s) = ECDSA_sign(sk, msg_hash)  — RFC 6979 deterministic k
        let (sig, _) = self
            .signing_key
            .sign_prehash(msg_hash.as_slice())
            .expect("signing should not fail for valid key");
        let sig: Signature = sig;
        let (r_bytes, s_bytes) = sig.split_bytes();

        let r = B256::from_slice(&r_bytes);
        let s = B256::from_slice(&s_bytes);

        // Step 3: nullifier = Poseidon2(NULL_DERIVE_TAG, r || s)
        let mut rs_data = Vec::with_capacity(64);
        rs_data.extend_from_slice(r.as_slice());
        rs_data.extend_from_slice(s.as_slice());
        let null_digest = poseidon2_hash(NULL_DERIVE_TAG, &rs_data);
        let nullifier = Nullifier::from_raw(digest_to_b256(&null_digest));

        let witness = NullifierWitness {
            r,
            s,
            address: self.address,
            nonce,
        };

        (nullifier, witness)
    }

    /// Get a reference to the domain binding.
    pub fn domain(&self) -> &DomainBinding {
        &self.domain
    }

    /// Get the verifying (public) key.
    pub fn verifying_key(&self) -> VerifyingKey {
        *self.signing_key.verifying_key()
    }

    /// Get the signing key (test-only).
    #[cfg(test)]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

/// Derive a valid secp256k1 secret key from an arbitrary seed.
///
/// Uses Keccak256 to hash the seed into 32 bytes. If the result
/// happens to be zero or ≥ n (astronomically unlikely), it re-hashes.
fn derive_secret_key(seed: &[u8]) -> [u8; 32] {
    let hash = Keccak256::digest(seed);
    let mut key = [0u8; 32];
    key.copy_from_slice(&hash);
    // Validate it's a valid secp256k1 scalar (overwhelmingly likely)
    // If not, hash again (virtually impossible in practice)
    if SigningKey::from_slice(&key).is_err() {
        let hash2 = Keccak256::digest(key);
        key.copy_from_slice(&hash2);
    }
    key
}

/// Derive Ethereum address from a secp256k1 signing key.
///
/// `address = Keccak256(uncompressed_pubkey[1..])[12..]`
///
/// Returns as B256 with 12 zero-padded leading bytes.
fn eth_address(key: &SigningKey) -> B256 {
    let verifying_key = key.verifying_key();
    let pubkey_bytes = verifying_key.to_encoded_point(false).to_bytes();
    // Skip the 0x04 prefix byte
    let hash = Keccak256::digest(&pubkey_bytes[1..]);
    let mut addr = [0u8; 32];
    addr[12..].copy_from_slice(&hash[12..]);
    B256::from(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_domain() -> DomainBinding {
        DomainBinding::local()
    }

    /// A fixed 32-byte test key (valid secp256k1 scalar).
    fn test_key() -> Vec<u8> {
        let mut key = [0u8; 32];
        key[31] = 1; // smallest valid key
        key.to_vec()
    }

    /// A different fixed 32-byte test key.
    fn test_key_b() -> Vec<u8> {
        let mut key = [0u8; 32];
        key[31] = 2;
        key.to_vec()
    }

    #[test]
    fn nullifier_determinism() {
        let w1 = Wallet::new(test_key(), test_domain());
        let w2 = Wallet::new(test_key(), test_domain());

        let (n1, _) = w1.current_nullifier();
        let (n2, _) = w2.current_nullifier();
        assert_eq!(n1, n2);
    }

    #[test]
    fn nullifier_uniqueness() {
        let wallet = Wallet::new(test_key(), test_domain());

        let (n0, _) = wallet.nullifier_at(0);
        let (n1, _) = wallet.nullifier_at(1);
        let (n2, _) = wallet.nullifier_at(2);

        assert_ne!(n0, n1);
        assert_ne!(n1, n2);
        assert_ne!(n0, n2);
    }

    #[test]
    fn different_keys_different_nullifiers() {
        let w1 = Wallet::new(test_key(), test_domain());
        let w2 = Wallet::new(test_key_b(), test_domain());

        let (n1, _) = w1.current_nullifier();
        let (n2, _) = w2.current_nullifier();
        assert_ne!(n1, n2);
    }

    #[test]
    fn nonce_increment() {
        let mut wallet = Wallet::new(test_key(), test_domain());

        assert_eq!(wallet.nonce(), 0);
        let prev = wallet.increment_nonce();
        assert_eq!(prev, 0);
        assert_eq!(wallet.nonce(), 1);
    }

    #[test]
    fn nonce_set() {
        let mut wallet = Wallet::new(test_key(), test_domain());
        wallet.set_nonce(42);
        assert_eq!(wallet.nonce(), 42);
    }

    #[test]
    fn debug_redacts_secret_key() {
        let wallet = Wallet::new(test_key(), test_domain());
        let debug_str = format!("{:?}", wallet);
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn witness_contains_valid_signature() {
        let wallet = Wallet::new(test_key(), test_domain());
        let (nullifier, witness) = wallet.nullifier_at(5);

        // Verify nullifier = Poseidon2(NULL_DERIVE_TAG, r || s)
        let mut rs_data = Vec::with_capacity(64);
        rs_data.extend_from_slice(witness.r.as_slice());
        rs_data.extend_from_slice(witness.s.as_slice());
        let expected =
            Nullifier::from_raw(digest_to_b256(&poseidon2_hash(NULL_DERIVE_TAG, &rs_data)));
        assert_eq!(nullifier, expected);
    }

    #[test]
    fn witness_signature_verifies() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;

        let wallet = Wallet::new(test_key(), test_domain());
        let (_, witness) = wallet.nullifier_at(0);

        // Reconstruct the message hash
        let mut data = Vec::with_capacity(32 + 8);
        data.extend_from_slice(wallet.address().as_slice());
        data.extend_from_slice(&0u64.to_be_bytes());
        let msg_digest = poseidon2_hash(PurposeTag::Nullifier.domain_tag(), &data);
        let msg_hash = digest_to_b256(&msg_digest);

        // Reconstruct the signature
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(witness.r.as_slice());
        sig_bytes[32..].copy_from_slice(witness.s.as_slice());
        let sig = Signature::from_bytes((&sig_bytes).into()).unwrap();

        // Verify
        let vk = wallet.verifying_key();
        vk.verify_prehash(msg_hash.as_slice(), &sig).unwrap();
    }

    #[test]
    fn address_is_deterministic() {
        let w1 = Wallet::new(test_key(), test_domain());
        let w2 = Wallet::new(test_key(), test_domain());
        assert_eq!(w1.address(), w2.address());
    }

    #[test]
    fn address_differs_for_different_keys() {
        let w1 = Wallet::new(test_key(), test_domain());
        let w2 = Wallet::new(test_key_b(), test_domain());
        assert_ne!(w1.address(), w2.address());
    }

    #[cfg(feature = "rand")]
    #[test]
    fn random_wallet() {
        let w1 = Wallet::random(test_domain());
        let w2 = Wallet::random(test_domain());

        let (n1, _) = w1.current_nullifier();
        let (n2, _) = w2.current_nullifier();
        assert_ne!(n1, n2);
    }
}
