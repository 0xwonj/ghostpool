#![cfg(feature = "sp1")]

use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
};

use ghostpool_prover::{LeafProver, LeafProvingRequest};
use ghostpool_prover_backends::sp1::{Sp1LeafCpuProver, Sp1ProofKind, build_sp1_leaf_guest_input};
use ghostpool_statement::test_utils::production_fixture_with_protocol_binding;
use ghostpool_verifier::LeafVerifier;
use ghostpool_verifier_backends::Sp1Verifier;

const DEFAULT_SP1_LEAF_ELF: &str = "target/sp1/ghostpool-sp1-leaf";

fn sp1_leaf_elf_path() -> PathBuf {
    env::var_os("GHOSTPOOL_SP1_LEAF_ELF")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(DEFAULT_SP1_LEAF_ELF)
        })
}

fn read_sp1_leaf_elf() -> Vec<u8> {
    let path = sp1_leaf_elf_path();
    fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "failed to read SP1 leaf ELF at {}: {err}; build it with \
             `cargo prove build --locked -p ghostpool-sp1-leaf-guest \
             --elf-name ghostpool-sp1-leaf --output-directory target/sp1 \
             --rustflags=-Cjump-tables=no`",
            path.display()
        )
    })
}

fn docker_daemon_available() -> bool {
    Command::new("docker")
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires built SP1 guest ELF and local SP1 compressed proving"]
async fn sp1_compressed_proof_verifies_against_production_fixture() {
    sp1_sdk::utils::setup_logger();

    let elf = read_sp1_leaf_elf();
    let prover = Sp1LeafCpuProver::setup_default_domain(Sp1ProofKind::Compressed, elf)
        .await
        .expect("SP1 setup should derive a compressed preflight manifest from the real guest ELF");
    let manifest = prover.manifest().clone();
    assert!(!manifest.security.admission_eligible);
    assert!(!manifest.security.zero_knowledge);
    assert!(
        manifest
            .encryption_binding_suite_id
            .is_admission_supported()
    );

    let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
    let output = prover
        .prove(LeafProvingRequest {
            inputs: fixture.inputs.clone(),
            witness: fixture.witness,
        })
        .await
        .expect("SP1 compressed proving should accept the production fixture witness");

    let verifier =
        Sp1Verifier::from_manifest(manifest.clone()).expect("manifest should load in verifier");
    let report = verifier
        .verify(&output.proof, &fixture.inputs)
        .await
        .expect("SP1 verifier should accept the generated compressed proof");

    assert_eq!(output.report.manifest_hash, manifest.manifest_hash());
    assert_eq!(report.manifest_hash, manifest.manifest_hash());
    assert!(output.report.privacy_profile.local_prover);
    assert!(!output.report.privacy_profile.remote_witness_disclosure);
    assert!(!report.privacy_profile.admission_eligible);
    assert!(!report.privacy_profile.zero_knowledge);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("not claimed zero-knowledge"))
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires built SP1 guest ELF; executes the guest and prints the cycle report"]
async fn sp1_execute_reports_guest_cycles() {
    sp1_sdk::utils::setup_logger();

    let elf = read_sp1_leaf_elf();
    let prover = Sp1LeafCpuProver::setup_default_domain(Sp1ProofKind::Compressed, elf.clone())
        .await
        .expect("SP1 setup should derive a compressed preflight manifest from the real guest ELF");
    let manifest = prover.manifest().clone();

    let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
    let input = build_sp1_leaf_guest_input(manifest, fixture.inputs, fixture.witness)
        .expect("fixture witness should encode as guest input");
    let encoded_input =
        ghostpool_sp1_leaf_types::encode_sp1_leaf_guest_input(&input).expect("input encodes");
    let mut stdin = sp1_sdk::SP1Stdin::new();
    stdin.write_slice(&encoded_input);

    let client = sp1_sdk::CpuProver::new().await;
    let (_public_values, report) = sp1_sdk::Prover::execute(&client, elf.into(), stdin)
        .await
        .expect("guest execution should succeed on the production fixture");
    println!("total instructions: {}", report.total_instruction_count());
    println!("syscall counts:\n{:#?}", report.syscall_counts);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires built SP1 guest ELF; times a core (unwrapped) SP1 proof for the cost ablation"]
async fn sp1_core_prove_timing_ablation() {
    sp1_sdk::utils::setup_logger();

    let elf = read_sp1_leaf_elf();
    let prover = Sp1LeafCpuProver::setup_default_domain(Sp1ProofKind::Compressed, elf.clone())
        .await
        .expect("SP1 setup should derive a compressed preflight manifest from the real guest ELF");
    let manifest = prover.manifest().clone();

    let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
    let input = build_sp1_leaf_guest_input(manifest, fixture.inputs, fixture.witness)
        .expect("fixture witness should encode as guest input");
    let encoded_input =
        ghostpool_sp1_leaf_types::encode_sp1_leaf_guest_input(&input).expect("input encodes");
    let mut stdin = sp1_sdk::SP1Stdin::new();
    stdin.write_slice(&encoded_input);

    let client = sp1_sdk::CpuProver::new().await;
    let proving_key = sp1_sdk::Prover::setup(&client, elf.into())
        .await
        .expect("setup should succeed");
    let started = std::time::Instant::now();
    use sp1_sdk::ProveRequest;
    let proof = sp1_sdk::Prover::prove(&client, &proving_key, stdin)
        .core()
        .await
        .expect("core proving should succeed on the production fixture");
    let elapsed = started.elapsed();
    let serialized = bincode::serialize(&proof).expect("core proof serializes");
    println!(
        "core prove time: {:.1}s, serialized core proof bytes: {}",
        elapsed.as_secs_f64(),
        serialized.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires built SP1 guest ELF and full local SP1 Groth16 proving"]
async fn sp1_groth16_proof_verifies_against_admission_manifest() {
    sp1_sdk::utils::setup_logger();

    if !cfg!(feature = "sp1-native-gnark") && !docker_daemon_available() {
        panic!(
            "SP1 Groth16 finalization requires a running Docker daemon by default; \
             alternatively run with `--features sp1,sp1-native-gnark` in an \
             environment with the native GNARK toolchain"
        );
    }

    let elf = read_sp1_leaf_elf();
    let prover = Sp1LeafCpuProver::setup_default_domain(Sp1ProofKind::Groth16, elf)
        .await
        .expect("SP1 setup should derive an admission manifest from the real guest ELF");
    let manifest = prover.manifest().clone();
    assert!(manifest.security.admission_eligible);
    assert!(manifest.security.zero_knowledge);
    assert!(
        manifest
            .encryption_binding_suite_id
            .is_admission_supported()
    );

    let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
    let output = prover
        .prove(LeafProvingRequest {
            inputs: fixture.inputs.clone(),
            witness: fixture.witness,
        })
        .await
        .expect("SP1 Groth16 proving should accept the production fixture witness");
    println!(
        "groth16 leaf proof payload bytes: {}",
        output.proof.data.len()
    );

    let verifier =
        Sp1Verifier::from_manifest(manifest.clone()).expect("manifest should load in verifier");
    let report = verifier
        .verify(&output.proof, &fixture.inputs)
        .await
        .expect("SP1 verifier should accept the generated Groth16 proof");

    assert_eq!(output.report.manifest_hash, manifest.manifest_hash());
    assert_eq!(report.manifest_hash, manifest.manifest_hash());
    assert!(output.report.privacy_profile.local_prover);
    assert!(!output.report.privacy_profile.remote_witness_disclosure);
    assert!(report.privacy_profile.admission_eligible);
    assert!(report.privacy_profile.zero_knowledge);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires built SP1 guest ELF and full local SP1 PLONK proving"]
async fn sp1_plonk_proof_verifies_against_admission_manifest() {
    sp1_sdk::utils::setup_logger();

    if !cfg!(feature = "sp1-native-gnark") && !docker_daemon_available() {
        panic!(
            "SP1 PLONK finalization requires a running Docker daemon by default; \
             alternatively run with `--features sp1,sp1-native-gnark` in an \
             environment with the native GNARK toolchain"
        );
    }

    let elf = read_sp1_leaf_elf();
    let prover = Sp1LeafCpuProver::setup_default_domain(Sp1ProofKind::Plonk, elf)
        .await
        .expect("SP1 setup should derive an admission manifest from the real guest ELF");
    let manifest = prover.manifest().clone();
    assert!(manifest.security.admission_eligible);
    assert!(manifest.security.zero_knowledge);
    assert!(
        manifest
            .encryption_binding_suite_id
            .is_admission_supported()
    );

    let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
    let output = prover
        .prove(LeafProvingRequest {
            inputs: fixture.inputs.clone(),
            witness: fixture.witness,
        })
        .await
        .expect("SP1 PLONK proving should accept the production fixture witness");

    let verifier =
        Sp1Verifier::from_manifest(manifest.clone()).expect("manifest should load in verifier");
    let report = verifier
        .verify(&output.proof, &fixture.inputs)
        .await
        .expect("SP1 verifier should accept the generated PLONK proof");

    assert_eq!(output.report.manifest_hash, manifest.manifest_hash());
    assert_eq!(report.manifest_hash, manifest.manifest_hash());
    assert!(output.report.privacy_profile.local_prover);
    assert!(!output.report.privacy_profile.remote_witness_disclosure);
    assert!(report.privacy_profile.admission_eligible);
    assert!(report.privacy_profile.zero_knowledge);
}

/// Directory holding the committed proof fixtures consumed by
/// `ghostpool-verifier-backends`'s `proof_fixtures` test.
fn proof_fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../verifier-backends/tests/fixtures")
}

/// Generate one real proof and write the fixture triple for `mode_name`.
///
/// Provenance (git commit, guest ELF sha256, SP1 version) is written separately
/// by `scripts/regenerate_proof_fixtures.sh`, which owns the environment facts.
async fn write_proof_fixture(proof_kind: Sp1ProofKind, mode_name: &str) {
    let elf = read_sp1_leaf_elf();
    let prover = Sp1LeafCpuProver::setup_default_domain(proof_kind, elf)
        .await
        .expect("SP1 setup should derive a manifest from the real guest ELF");
    let manifest = prover.manifest().clone();

    let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
    let output = prover
        .prove(LeafProvingRequest {
            inputs: fixture.inputs.clone(),
            witness: fixture.witness,
        })
        .await
        .expect("proving should accept the production fixture witness");

    // Fail closed: never write a fixture that does not verify.
    let verifier =
        Sp1Verifier::from_manifest(manifest.clone()).expect("manifest should load in verifier");
    verifier
        .verify(&output.proof, &fixture.inputs)
        .await
        .expect("generated proof must verify before it is committed as a fixture");

    let dir = proof_fixture_dir();
    fs::create_dir_all(&dir).expect("fixture dir should be creatable");
    fs::write(
        dir.join(format!("{mode_name}.envelope.bin")),
        &output.proof.data,
    )
    .expect("write envelope");
    fs::write(
        dir.join(format!("{mode_name}.public_inputs.json")),
        serde_json::to_vec_pretty(&fixture.inputs).expect("serialize public inputs"),
    )
    .expect("write public inputs");
    fs::write(
        dir.join(format!("{mode_name}.manifest.json")),
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");

    println!(
        "wrote {mode_name} fixture: {} proof bytes",
        output.proof.data.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "regenerates committed proof fixtures; needs the guest ELF, ~40GB RAM, and Docker for the Groth16 wrap"]
async fn regenerate_proof_fixtures() {
    sp1_sdk::utils::setup_logger();

    write_proof_fixture(Sp1ProofKind::Compressed, "compressed").await;

    if !cfg!(feature = "sp1-native-gnark") && !docker_daemon_available() {
        panic!(
            "the Groth16 fixture needs a running Docker daemon (sp1-gnark) by default; \
             alternatively run with `--features sp1,sp1-native-gnark`"
        );
    }
    write_proof_fixture(Sp1ProofKind::Groth16, "groth16").await;
}
