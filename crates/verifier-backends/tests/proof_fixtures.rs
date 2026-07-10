//! Verification and tamper-rejection tests over committed real SP1 proofs.
//!
//! These lock the paper's soundness claims as regressions. Verification needs
//! only the manifest and the circuit verifying key that `sp1-verifier` embeds as
//! a constant, so these tests need no guest ELF, no proving key, and no Docker,
//! and they run in CI on every push. Proof *generation* is the expensive half
//! (~40 GB of memory, plus Docker for the Groth16 wrap) and lives behind
//! `scripts/regenerate_proof_fixtures.sh`.
//!
//! If the statement relation or the guest program changes, the program verifying
//! key changes and `*_fixture_verifies` fails. That is the intended signal: the
//! proven relation moved, so the fixtures must be regenerated and the claim
//! restated.

#![cfg(feature = "sp1")]

use std::{fs, path::PathBuf};

use alloy_primitives::B256;
use ghostpool_primitives::{LeafProof, LeafPublicInputs, NullifierIndex};
use ghostpool_proof_types::{ProofBackendManifest, ProofMode, proof_data::Sp1ProofEnvelope};
use ghostpool_verifier::{LeafVerifier, VerifyError};
use ghostpool_verifier_backends::Sp1Verifier;

/// Upper bound used when decoding a stored envelope for tampering.
const MAX_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;

struct Fixture {
    manifest: ProofBackendManifest,
    inputs: LeafPublicInputs,
    proof: LeafProof,
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn load(mode: &str) -> Fixture {
    let dir = fixture_dir();
    let read = |suffix: &str| {
        let path = dir.join(format!("{mode}.{suffix}"));
        fs::read(&path).unwrap_or_else(|err| {
            panic!(
                "missing proof fixture {}: {err}\n\
                 regenerate with `bash scripts/regenerate_proof_fixtures.sh`",
                path.display()
            )
        })
    };

    let manifest: ProofBackendManifest = serde_json::from_slice(&read("manifest.json"))
        .expect("fixture manifest should deserialize");
    let inputs: LeafPublicInputs = serde_json::from_slice(&read("public_inputs.json"))
        .expect("fixture public inputs should deserialize");
    let proof = LeafProof::new(read("envelope.bin"));

    Fixture {
        manifest,
        inputs,
        proof,
    }
}

/// Re-encode the fixture envelope after applying `mutate`.
fn mutated_proof(fixture: &Fixture, mutate: impl FnOnce(&mut Sp1ProofEnvelope)) -> LeafProof {
    let mut envelope = Sp1ProofEnvelope::decode(&fixture.proof.data, MAX_ENVELOPE_BYTES)
        .expect("stored envelope should decode");
    mutate(&mut envelope);
    LeafProof::new(envelope.encode())
}

async fn verify(fixture: &Fixture, proof: &LeafProof) -> Result<(), VerifyError> {
    let verifier =
        Sp1Verifier::from_manifest(fixture.manifest.clone()).expect("manifest should load");
    verifier.verify(proof, &fixture.inputs).await.map(|_| ())
}

// --- Groth16: the admission-grade zero-knowledge path -----------------------

#[tokio::test]
async fn groth16_fixture_verifies() {
    let fixture = load("groth16");
    assert_eq!(fixture.manifest.proof_mode, ProofMode::Sp1Groth16);
    verify(&fixture, &fixture.proof)
        .await
        .expect("committed Groth16 proof should verify against its manifest");
}

#[tokio::test]
async fn groth16_fixture_manifest_is_admission_eligible_and_zero_knowledge() {
    let fixture = load("groth16");
    assert!(fixture.manifest.security.admission_eligible);
    assert!(fixture.manifest.security.zero_knowledge);
    assert!(!fixture.manifest.is_known_non_production_backend());
    assert!(
        fixture
            .manifest
            .encryption_binding_suite_id
            .is_admission_supported()
    );
}

#[tokio::test]
async fn groth16_fixture_proof_bytes_tampered_rejected() {
    let fixture = load("groth16");
    let tampered = mutated_proof(&fixture, |envelope| {
        let mut bytes = envelope.proof_bytes.to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        envelope.proof_bytes = bytes.into();
    });

    assert!(matches!(
        verify(&fixture, &tampered).await.unwrap_err(),
        VerifyError::InvalidProof
    ));
}

#[tokio::test]
async fn groth16_fixture_journal_tampered_rejected() {
    let fixture = load("groth16");
    let tampered = mutated_proof(&fixture, |envelope| {
        let mut bytes = envelope.public_values.to_vec();
        bytes[0] ^= 0x01;
        envelope.public_values = bytes.into();
    });

    // The journal is checked against the manifest-derived expectation before any
    // SNARK work, so this must be rejected as a public-input mismatch.
    assert!(matches!(
        verify(&fixture, &tampered).await.unwrap_err(),
        VerifyError::PublicInputMismatch(_)
    ));
}

#[tokio::test]
async fn groth16_fixture_public_inputs_mutated_rejected() {
    let mut fixture = load("groth16");
    fixture.inputs.nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xAB));

    // The verifier recomputes the expected journal from (manifest, inputs), so a
    // swapped nullifier can never be matched by the stored proof's journal.
    assert!(matches!(
        verify(&fixture, &fixture.proof).await.unwrap_err(),
        VerifyError::PublicInputMismatch(_)
    ));
}

#[tokio::test]
async fn groth16_fixture_mode_relabeled_rejected() {
    let fixture = load("groth16");
    // Relabel a real Groth16 proof as compressed: the envelope mode must be
    // checked against the manifest mode before any SNARK verification.
    let tampered = mutated_proof(&fixture, |envelope| {
        envelope.proof_mode = ProofMode::Sp1Compressed;
    });

    assert!(matches!(
        verify(&fixture, &tampered).await.unwrap_err(),
        VerifyError::UnsupportedProofFormat(_)
    ));
}

#[tokio::test]
async fn groth16_fixture_sp1_version_mismatch_rejected() {
    let fixture = load("groth16");
    let tampered = mutated_proof(&fixture, |envelope| {
        envelope.sp1_version = "v0.0.0-not-the-circuit-version".to_owned();
    });

    assert!(matches!(
        verify(&fixture, &tampered).await.unwrap_err(),
        VerifyError::ManifestMismatch(_)
    ));
}

// --- Compressed: verifies, but is never admission-eligible ------------------

#[tokio::test]
async fn compressed_fixture_verifies() {
    let fixture = load("compressed");
    assert_eq!(fixture.manifest.proof_mode, ProofMode::Sp1Compressed);
    verify(&fixture, &fixture.proof)
        .await
        .expect("committed compressed proof should verify against its manifest");
}

#[tokio::test]
async fn compressed_fixture_is_not_admission_eligible() {
    let fixture = load("compressed");
    // SP1 compressed is a cost-profiling backend. Its manifest must never claim
    // admission eligibility or zero-knowledge, and the pool's
    // known-non-production-backend check must catch it.
    assert!(!fixture.manifest.security.admission_eligible);
    assert!(!fixture.manifest.security.zero_knowledge);
    assert!(fixture.manifest.is_known_non_production_backend());
}

#[tokio::test]
async fn compressed_fixture_proof_bytes_tampered_rejected() {
    let fixture = load("compressed");
    let tampered = mutated_proof(&fixture, |envelope| {
        let mut bytes = envelope.proof_bytes.to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        envelope.proof_bytes = bytes.into();
    });

    assert!(verify(&fixture, &tampered).await.is_err());
}
