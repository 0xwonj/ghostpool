//! Transaction preparation pipeline.

use alloy_consensus::{TxEip1559, transaction::RlpEcdsaDecodableTx};
use alloy_eips::Encodable2718;
use alloy_primitives::Bytes as AlloyBytes;
use alloy_primitives::U256;
use ghostpool_commitments::{CiphertextCommitmentInput, CommitmentSuite, TxCommitInput};
use ghostpool_crypto::{NullifierH2cSuite, SlotId, derive_gamma, resolve_nullifier_h2c_suite};
use ghostpool_primitives::{LeafPublicInputs, PROTOCOL_VERSION, PublicMeta, TxEnvelopeBuilder};
use ghostpool_proof_types::RemoteProverProfile;
use ghostpool_prover::{LeafProver, LeafProvingRequest};
use ghostpool_statement::{LeafWitness, NullifierWitness};

use crate::{
    AccountProofRequest, AnchorHeaderRequest, ClientEncryptionAdapter, ClientError,
    ClientPrivacyReport, ClientResult, EncryptionBindingRequestContext, EncryptionRequest,
    GhostPoolClient, LocalSignerWitnessProvider, PreparationReport,
    PrepareEncryptedTransactionRequest, PreparedEncryptedTransaction, SigningWitnessRequest,
};

impl<W, K, P, E, S> GhostPoolClient<W, K, P, E, S>
where
    W: crate::PrivateWitnessProvider,
    K: LocalSignerWitnessProvider,
    P: LeafProver<LeafWitness>,
    E: ClientEncryptionAdapter,
{
    /// Prepare one encrypted transaction envelope and local proof.
    pub async fn prepare_encrypted_transaction(
        &self,
        request: PrepareEncryptedTransactionRequest,
    ) -> ClientResult<PreparedEncryptedTransaction> {
        self.config.validate()?;
        if self.prover.manifest() != &self.config.proof_manifest {
            return Err(ClientError::InvalidConfig(
                "prover manifest does not match client config",
            ));
        }
        if self.config.domain.version != PROTOCOL_VERSION {
            return Err(ClientError::InvalidConfig("unsupported protocol version"));
        }
        // Pre-flight privacy gate: refuse to hand any witness material to a
        // prover whose manifest declares a remote prover. A remote prover would
        // see the signing scalar, account proof, and plaintext transaction,
        // defeating the privacy goal. This runs before any witness is fetched or
        // proved; the post-proof `local_prover` report check below remains as
        // defense-in-depth against an adapter that misreports its profile.
        if matches!(
            self.config.proof_manifest.security.remote_prover,
            RemoteProverProfile::Remote { .. }
        ) {
            return Err(ClientError::UnsupportedOperation(
                "proof manifest declares a remote prover; local proving is required for private admission",
            ));
        }

        let signed_tx = decode_signed_eip1559(&request.signed_eip1559_tx)?;
        let tx = signed_tx.tx();
        if tx.chain_id != self.config.domain.chain_id {
            return Err(ClientError::InvalidRequest(
                "transaction chain_id does not match client domain",
            ));
        }

        let sender = signed_tx
            .recover_signer()
            .map_err(|_| ClientError::InvalidRequest("signature recovery failed"))?;
        let signing_response = self
            .signer_witness_provider
            .signing_witness(&SigningWitnessRequest {
                chain_id: self.config.domain.chain_id,
                address: sender,
                anchor: request.anchor,
                tx_signing_hash: signed_tx.signature_hash(),
            })
            .await?;
        if signing_response.signing_scalar.ethereum_address() != sender {
            return Err(ClientError::InvalidRequest(
                "signing witness does not match recovered sender",
            ));
        }

        // Witness-provider locality is a configuration-level trust assumption:
        // the account-proof request discloses `sender` and the anchor to the
        // provider, so a provider pointed at a third-party endpoint leaks the
        // address. The provider reports disclosure facts after the fact
        // (`WitnessProviderReport`), but locality itself is not enforced here;
        // production deployments must configure a local witness provider.
        let account_response = self
            .witness_provider
            .account_proof(&AccountProofRequest {
                chain_id: self.config.domain.chain_id,
                address: sender,
                anchor: request.anchor,
            })
            .await?;
        let header_response = self
            .witness_provider
            .anchor_header(&AnchorHeaderRequest {
                chain_id: self.config.domain.chain_id,
                anchor: request.anchor,
            })
            .await?;

        // Fail fast on bad witnesses before spending proving work. The
        // statement re-enforces both relations in-proof.
        ghostpool_statement::verify_anchor_header_witness(
            &header_response.header_rlp,
            &request.anchor,
        )
        .map_err(|source| ClientError::WitnessVerification {
            context: "anchor header witness",
            source,
        })?;
        ghostpool_statement::verify_account_proof_witness(
            sender,
            &account_response.witness,
            request.anchor.state_root,
        )
        .map_err(|source| ClientError::WitnessVerification {
            context: "account proof witness",
            source,
        })?;

        let commitment_suite = self.config.proof_manifest.commitment_suite()?;
        let nullifier_h2c_suite = resolve_nullifier_h2c_suite(&self.config.nullifier_h2c_suite_id)?;
        let protocol_hash = self.config.proof_manifest.protocol_hash()?;
        let public_meta = PublicMeta::new(
            tx.gas_limit,
            U256::from(tx.max_fee_per_gas),
            U256::from(tx.max_priority_fee_per_gas),
        );
        let signed_payload = AlloyBytes::from(request.signed_eip1559_tx.to_vec());
        let payload_commitment = commitment_suite.payload_commitment(
            self.config.domain.chain_id,
            self.config.domain.version,
            &signed_payload,
        );
        let public_meta_commitment = commitment_suite.public_meta_commitment(&public_meta);
        let slot = SlotId {
            admission_domain_id: self.config.domain.admission_domain_id,
            chain_id: self.config.domain.chain_id,
            protocol_version: self.config.domain.version,
            address: sender,
            nonce: tx.nonce,
        };
        let base = nullifier_h2c_suite.hash_slot_to_base(&slot)?;
        let gamma = derive_gamma(&signing_response.signing_scalar, &base);
        let nullifier =
            commitment_suite.nullifier_index_from_sec1_gamma(gamma.to_compressed_sec1().as_bytes());

        let encryption_output = self
            .encryption_adapter
            .encrypt(&EncryptionRequest {
                payload: request.signed_eip1559_tx.clone(),
                binding_suite_id: self.config.encryption_binding_suite_id.clone(),
                binding_context: EncryptionBindingRequestContext {
                    chain_id: self.config.domain.chain_id,
                    protocol_version: self.config.domain.version,
                    anchor: request.anchor,
                    public_meta_commitment,
                    nullifier,
                    payload_commitment,
                },
                encryption_context: request.encryption_context,
            })
            .await?;
        if encryption_output.binding_suite_id != self.config.encryption_binding_suite_id {
            return Err(ClientError::Encryption(
                "encryption adapter returned the wrong binding suite".into(),
            ));
        }
        if self.config.uses_production_encryption_binding()
            && !encryption_output.production_encryption
        {
            return Err(ClientError::Encryption(
                "production binding suite requires production encryption output".into(),
            ));
        }

        let ciphertext_commitment =
            commitment_suite.ciphertext_commitment(CiphertextCommitmentInput {
                chain_id: self.config.domain.chain_id,
                protocol_version: self.config.domain.version,
                encryption_header: &encryption_output.encryption_header,
                anchor: &request.anchor,
                public_meta_commitment,
                nullifier,
                payload_commitment,
                ciphertext: &encryption_output.ciphertext,
            });
        let tx_commit = commitment_suite.tx_commit(TxCommitInput {
            chain_id: self.config.domain.chain_id,
            protocol_version: self.config.domain.version,
            protocol_hash,
            payload_commitment,
            ciphertext_commitment,
            nullifier,
            public_meta_commitment,
            anchor: &request.anchor,
        });
        let public_inputs = LeafPublicInputs::new(
            nullifier,
            payload_commitment,
            ciphertext_commitment,
            public_meta_commitment,
            tx_commit,
            request.anchor,
            self.config.domain.chain_id,
            protocol_hash,
            self.config.domain.version,
        );

        let leaf_witness = LeafWitness {
            signed_eip1559_tx: signed_payload,
            public_meta: public_meta.clone(),
            account_proof: account_response.witness,
            anchor_header_rlp: header_response.header_rlp,
            nullifier_witness: NullifierWitness {
                signing_scalar: signing_response.signing_scalar,
            },
            encryption_binding: encryption_output.to_statement_witness(),
        };
        let proving_output = self
            .prover
            .prove(LeafProvingRequest {
                inputs: public_inputs.clone(),
                witness: leaf_witness,
            })
            .await?;
        let expected_manifest_hash = self.config.proof_manifest.manifest_hash();
        let expected_public_input_hash = self
            .config
            .proof_manifest
            .leaf_public_inputs_hash(&public_inputs)?;
        if proving_output.report.manifest_hash != expected_manifest_hash
            || proving_output.report.protocol_hash != public_inputs.protocol_hash
            || proving_output.report.public_input_hash != expected_public_input_hash
            || proving_output.report.backend_kind != self.config.proof_manifest.backend_kind
            || proving_output.report.proof_mode != self.config.proof_manifest.proof_mode
        {
            return Err(ClientError::Prover(
                ghostpool_prover::ProverError::ManifestMismatch(
                    "prover report does not match prepared public inputs".into(),
                ),
            ));
        }
        let prover_privacy = proving_output.report.privacy_profile.clone();
        if !prover_privacy.local_prover || prover_privacy.remote_witness_disclosure {
            return Err(ClientError::UnsupportedOperation(
                "remote prover witness disclosure is not supported by this preparation pipeline",
            ));
        }

        let envelope = TxEnvelopeBuilder::new()
            .ciphertext(encryption_output.ciphertext.clone())
            .encryption_header(encryption_output.encryption_header.clone())
            .payload_commitment(payload_commitment)
            .ciphertext_commitment(ciphertext_commitment)
            .nullifier(nullifier)
            .leaf_proof(proving_output.proof)
            .public_meta(public_meta)
            .tx_commit(tx_commit)
            .anchor(request.anchor)
            .chain_id(self.config.domain.chain_id)
            .protocol_version(self.config.domain.version)
            .build()
            .map_err(|_| ClientError::InvalidRequest("failed to build transaction envelope"))?;

        let privacy = ClientPrivacyReport::from_preparation_facts(
            account_response.report.address_disclosed,
            signing_response.report.signing_secret_exported,
            prover_privacy.local_prover,
            prover_privacy.remote_witness_disclosure,
            format!(
                "{}; {}; prover: {}",
                account_response.report.disclosure,
                signing_response.report.disclosure,
                prover_privacy.witness_disclosure
            ),
        );
        Ok(PreparedEncryptedTransaction {
            envelope,
            public_inputs,
            prover_report: proving_output.report,
            witness_report: account_response.report,
            signing_witness_report: signing_response.report,
            preparation_report: PreparationReport {
                encryption_binding_suite_id: encryption_output.binding_suite_id,
                encryption_label: encryption_output.encryption_label,
                production_encryption: encryption_output.production_encryption,
                privacy,
            },
        })
    }
}

fn decode_signed_eip1559(bytes: &bytes::Bytes) -> ClientResult<alloy_consensus::Signed<TxEip1559>> {
    if bytes.first().copied() != Some(0x02) {
        return Err(ClientError::InvalidRequest(
            "signed transaction must be EIP-1559 typed transaction",
        ));
    }

    let mut raw = bytes.as_ref();
    let signed = TxEip1559::eip2718_decode(&mut raw)
        .map_err(|_| ClientError::InvalidRequest("invalid EIP-1559 transaction encoding"))?;
    if !raw.is_empty() {
        return Err(ClientError::InvalidRequest(
            "trailing transaction bytes are not allowed",
        ));
    }
    if signed.encoded_2718().as_slice() != bytes.as_ref() {
        return Err(ClientError::InvalidRequest(
            "non-canonical transaction encoding",
        ));
    }
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alloy_consensus::{SignableTransaction, TxEip1559, crypto::secp256k1::sign_message};
    use alloy_eips::{Encodable2718, eip2930::AccessList};
    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256, address};
    use alloy_trie::{
        EMPTY_ROOT_HASH, HashBuilder, KECCAK_EMPTY, TrieAccount, proof::ProofRetainer,
    };
    use async_trait::async_trait;
    use ghostpool_crypto::SigningScalar;
    use ghostpool_primitives::{ChainAnchor, DomainBinding, EncryptionBindingSuiteId, LeafProof};
    use ghostpool_proof_types::{ProofBackendManifest, ProofMode};
    use ghostpool_prover::{LeafProvingOutput, ProverPrivacyProfile, ProverReport, ProverResult};
    use ghostpool_statement::{
        AccountProofWitness, NativeChecker, NativeStatementChecker, StatementConfig,
        StatementLimits,
    };
    use rand_core::{CryptoRng, RngCore};

    use crate::{
        ClientConfig, GhostPoolClient, Secp256k1EciesEncryptionAdapter,
        StaticSignerWitnessProvider, StaticWitnessProvider,
    };

    use super::*;

    fn secret() -> SigningScalar {
        SigningScalar::from_bytes([7u8; 32]).unwrap()
    }

    fn test_tx() -> TxEip1559 {
        TxEip1559 {
            chain_id: 31337,
            nonce: 7,
            gas_limit: 50_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 2,
            to: TxKind::Call(address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6")),
            value: U256::from(10),
            access_list: AccessList::default(),
            input: AlloyBytes::from(vec![0, 1, 2, 0]),
        }
    }

    fn sign_tx(tx: TxEip1559, secret: &SigningScalar) -> bytes::Bytes {
        let signature =
            sign_message(B256::from(*secret.to_bytes()), tx.signature_hash()).expect("sign tx");
        bytes::Bytes::from(tx.into_signed(signature).encoded_2718().to_vec())
    }

    fn account_proof(sender: Address, nonce: u64, balance: U256) -> (B256, AccountProofWitness) {
        let key = alloy_trie::Nibbles::unpack(alloy_primitives::keccak256(sender));
        let account = TrieAccount {
            nonce,
            balance,
            storage_root: EMPTY_ROOT_HASH,
            code_hash: KECCAK_EMPTY,
        };
        let account_rlp = alloy_rlp::encode(account).to_vec();
        let retainer = ProofRetainer::from_iter([key]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        hash_builder.add_leaf(key, &account_rlp);
        let root = hash_builder.root();
        let proof_nodes = hash_builder
            .take_proof_nodes()
            .into_nodes_sorted()
            .into_iter()
            .map(|(_, node)| node)
            .collect();
        (
            root,
            AccountProofWitness {
                account_rlp: Some(account_rlp),
                proof_nodes,
            },
        )
    }

    #[derive(Debug)]
    struct NativeCheckingProver {
        manifest: ProofBackendManifest,
        privacy_profile: ProverPrivacyProfile,
    }

    #[async_trait]
    impl ghostpool_prover::LeafProver<LeafWitness> for NativeCheckingProver {
        fn manifest(&self) -> &ProofBackendManifest {
            &self.manifest
        }

        async fn prove(
            &self,
            request: LeafProvingRequest<LeafWitness>,
        ) -> ProverResult<LeafProvingOutput> {
            let checker = NativeChecker::new(StatementConfig {
                admission_domain_id: self.manifest.admission_domain_id,
                chain_id: request.inputs.chain_id,
                protocol_version: request.inputs.protocol_version,
                protocol_binding: self.manifest.protocol_binding(),
                allow_insecure_fixture_encryption_binding: false,
                limits: StatementLimits::default(),
            });
            checker
                .check(&request.witness, &request.inputs)
                .map_err(|err| ghostpool_prover::ProverError::WitnessRejected(err.to_string()))?;
            let proof = LeafProof::new(vec![0x42; 32]);
            let report = ProverReport::new(
                &self.manifest,
                &proof,
                &request.inputs,
                Duration::ZERO,
                self.privacy_profile.clone(),
            )?;
            Ok(LeafProvingOutput { proof, report })
        }
    }

    struct FixedRng {
        calls: usize,
    }

    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            0x05050505
        }

        fn next_u64(&mut self) -> u64 {
            0x0505050505050505
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let value = if self.calls == 0 { 9 } else { 5 };
            dest.fill(value);
            self.calls += 1;
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for FixedRng {}

    fn production_fixture_manifest() -> ProofBackendManifest {
        let mut manifest = ProofBackendManifest::insecure_fixture();
        manifest.proof_mode = ProofMode::Fixture;
        manifest.encryption_binding_suite_id =
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1();
        manifest
    }

    fn local_privacy_profile() -> ProverPrivacyProfile {
        ProverPrivacyProfile {
            local_prover: true,
            remote_witness_disclosure: false,
            witness_disclosure: "local native-checking test prover".into(),
        }
    }

    fn remote_privacy_profile() -> ProverPrivacyProfile {
        ProverPrivacyProfile {
            local_prover: false,
            remote_witness_disclosure: true,
            witness_disclosure: "remote test prover receives full leaf witness".into(),
        }
    }

    fn setup_preparation_case() -> (
        SigningScalar,
        bytes::Bytes,
        Address,
        ChainAnchor,
        AlloyBytes,
        AccountProofWitness,
        ProofBackendManifest,
    ) {
        let secret = secret();
        let tx = test_tx();
        let signed_tx = sign_tx(tx.clone(), &secret);
        let sender = secret.ethereum_address();
        let (state_root, proof_witness) =
            account_proof(sender, tx.nonce, U256::from(1_000_000_000u64));
        let (anchor, header_rlp) =
            ghostpool_statement::test_utils::anchor_with_header(100, state_root, 10);
        let manifest = production_fixture_manifest();
        (
            secret,
            signed_tx,
            sender,
            anchor,
            header_rlp,
            proof_witness,
            manifest,
        )
    }

    #[tokio::test]
    async fn client_prepares_envelope_accepted_by_native_statement_checker() {
        let (secret, signed_tx, sender, anchor, header_rlp, proof_witness, manifest) =
            setup_preparation_case();
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(31337, sender, anchor, proof_witness, header_rlp),
            StaticSignerWitnessProvider::new(31337, secret),
            NativeCheckingProver {
                manifest,
                privacy_profile: local_privacy_profile(),
            },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        let prepared = client
            .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                signed_eip1559_tx: signed_tx,
                anchor,
                encryption_context: bytes::Bytes::new(),
            })
            .await
            .unwrap();

        assert!(prepared.preparation_report.production_encryption);
        assert_eq!(
            prepared.envelope.tx_commit(),
            prepared.public_inputs.tx_commit
        );
        assert_eq!(
            prepared.envelope.nullifier(),
            prepared.public_inputs.nullifier
        );
        assert!(!prepared.signing_witness_report.signing_secret_exported);
        assert!(!prepared.witness_report.remote_endpoint_used);
    }

    #[tokio::test]
    async fn client_rejects_prover_manifest_mismatch() {
        let (secret, signed_tx, sender, anchor, header_rlp, proof_witness, manifest) =
            setup_preparation_case();
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest,
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(31337, sender, anchor, proof_witness, header_rlp),
            StaticSignerWitnessProvider::new(31337, secret),
            NativeCheckingProver {
                manifest: ProofBackendManifest::insecure_fixture(),
                privacy_profile: local_privacy_profile(),
            },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        assert!(matches!(
            client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx,
                    anchor,
                    encryption_context: bytes::Bytes::new(),
                })
                .await
                .unwrap_err(),
            ClientError::InvalidConfig(_)
        ));
    }

    #[tokio::test]
    async fn client_rejects_future_nonce_against_exact_anchor_proof() {
        let secret = secret();
        let mut tx = test_tx();
        tx.nonce = 8;
        let signed_tx = sign_tx(tx, &secret);
        let sender = secret.ethereum_address();
        let (state_root, proof_witness) = account_proof(sender, 7, U256::from(1_000_000_000u64));
        let (anchor, header_rlp) =
            ghostpool_statement::test_utils::anchor_with_header(100, state_root, 10);
        let manifest = production_fixture_manifest();
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(31337, sender, anchor, proof_witness, header_rlp),
            StaticSignerWitnessProvider::new(31337, secret),
            NativeCheckingProver {
                manifest,
                privacy_profile: local_privacy_profile(),
            },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        assert!(matches!(
            client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx,
                    anchor,
                    encryption_context: bytes::Bytes::new(),
                })
                .await
                .unwrap_err(),
            ClientError::Prover(_)
        ));
    }

    /// Prover that must never be reached; proves fail-fast witness checks run
    /// before proving.
    #[derive(Debug)]
    struct UnreachableProver {
        manifest: ProofBackendManifest,
    }

    #[async_trait]
    impl ghostpool_prover::LeafProver<LeafWitness> for UnreachableProver {
        fn manifest(&self) -> &ProofBackendManifest {
            &self.manifest
        }

        async fn prove(
            &self,
            _request: LeafProvingRequest<LeafWitness>,
        ) -> ProverResult<LeafProvingOutput> {
            panic!("prover must not run when witness verification fails fast");
        }
    }

    #[tokio::test]
    async fn client_rejects_bad_anchor_header_before_proving() {
        let (secret, signed_tx, sender, anchor, _header_rlp, proof_witness, manifest) =
            setup_preparation_case();
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(
                31337,
                sender,
                anchor,
                proof_witness,
                AlloyBytes::from_static(b"not the anchor header"),
            ),
            StaticSignerWitnessProvider::new(31337, secret),
            UnreachableProver { manifest },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        assert!(matches!(
            client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx,
                    anchor,
                    encryption_context: bytes::Bytes::new(),
                })
                .await
                .unwrap_err(),
            ClientError::WitnessVerification {
                context: "anchor header witness",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn client_rejects_bad_account_witness_before_proving() {
        let (secret, signed_tx, sender, _anchor, _header_rlp, proof_witness, manifest) =
            setup_preparation_case();
        // Anchor/header agree on a state root that does not match the proof.
        let (anchor, header_rlp) =
            ghostpool_statement::test_utils::anchor_with_header(100, B256::repeat_byte(0x44), 10);
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(31337, sender, anchor, proof_witness, header_rlp),
            StaticSignerWitnessProvider::new(31337, secret),
            UnreachableProver { manifest },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        assert!(matches!(
            client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx,
                    anchor,
                    encryption_context: bytes::Bytes::new(),
                })
                .await
                .unwrap_err(),
            ClientError::WitnessVerification {
                context: "account proof witness",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn client_rejects_remote_prover_witness_disclosure() {
        let (secret, signed_tx, sender, anchor, header_rlp, proof_witness, manifest) =
            setup_preparation_case();
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(31337, sender, anchor, proof_witness, header_rlp),
            StaticSignerWitnessProvider::new(31337, secret),
            NativeCheckingProver {
                manifest,
                privacy_profile: remote_privacy_profile(),
            },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        assert!(matches!(
            client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx,
                    anchor,
                    encryption_context: bytes::Bytes::new(),
                })
                .await
                .unwrap_err(),
            ClientError::UnsupportedOperation(_)
        ));
    }

    #[tokio::test]
    async fn client_rejects_declared_remote_prover_manifest_before_witness() {
        // A manifest that declares a remote prover must be refused pre-flight,
        // before any witness is fetched or handed to the prover. UnreachableProver
        // panics if reached, so passing proves the witness never leaves the client.
        let (secret, signed_tx, sender, anchor, header_rlp, proof_witness, mut manifest) =
            setup_preparation_case();
        manifest.security.remote_prover = RemoteProverProfile::Remote {
            provider_id: bytes::Bytes::from_static(b"remote-prover-1"),
            witness_disclosure: "remote prover receives the full leaf witness".into(),
        };
        let config = ClientConfig::new(
            DomainBinding::local(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            config,
            StaticWitnessProvider::new(31337, sender, anchor, proof_witness, header_rlp),
            StaticSignerWitnessProvider::new(31337, secret),
            UnreachableProver { manifest },
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                bytes::Bytes::from_static(b"epoch-1"),
                FixedRng { calls: 0 },
            ),
        );

        assert!(matches!(
            client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx,
                    anchor,
                    encryption_context: bytes::Bytes::new(),
                })
                .await
                .unwrap_err(),
            ClientError::UnsupportedOperation(_)
        ));
    }
}
