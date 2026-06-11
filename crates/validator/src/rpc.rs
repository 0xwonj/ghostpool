//! HTTP RPC server for GhostPool validator.
//!
//! Provides endpoints for transaction submission and pool queries.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use ghostpool_mempool::{GhostPool, SubmitResult, TransactionOrigin, TransactionPool};
use ghostpool_primitives::TxEnvelope;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::config::RpcConfig;

/// Shared state for RPC handlers.
struct RpcState {
    pool: Arc<GhostPool>,
}

/// Response for transaction submission.
#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitResponse {
    /// Whether the transaction was accepted.
    pub accepted: bool,
    /// The nullifier of the submitted transaction.
    pub nullifier: String,
    /// Result type: "verified" or "replaced".
    pub result: String,
}

/// Response for health check.
#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
}

/// Error response.
#[derive(Debug, Serialize, Deserialize)]
struct ErrorResponse {
    /// Stable machine-readable rejection code.
    code: String,
    /// Human-readable error message.
    error: String,
    /// Whether the same operation may succeed on retry.
    retriable: bool,
    /// Whether the submitted envelope should be dropped permanently.
    should_drop: bool,
}

/// Build the axum router with all endpoints.
fn build_router(pool: Arc<GhostPool>, config: &RpcConfig) -> Router {
    let state = Arc::new(RpcState { pool });

    Router::new()
        .route("/api/v1/tx/submit", post(submit_tx))
        .route("/api/v1/pool/stats", get(pool_stats))
        .route("/api/v1/health", get(health))
        .layer(axum::extract::DefaultBodyLimit::max(config.max_body_bytes))
        .layer(tower::limit::ConcurrencyLimitLayer::new(
            config.max_connections,
        ))
        .with_state(state)
}

/// POST /api/v1/tx/submit — Submit a transaction envelope.
async fn submit_tx(
    State(state): State<Arc<RpcState>>,
    axum::Json(envelope): axum::Json<TxEnvelope>,
) -> impl IntoResponse {
    let nullifier = envelope.nullifier().to_string();

    match state
        .pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await
    {
        Ok(result) => {
            let result_str = match result {
                SubmitResult::Verified => "verified",
                SubmitResult::Replaced { .. } => "replaced",
            };
            (
                StatusCode::OK,
                axum::Json(SubmitResponse {
                    accepted: true,
                    nullifier,
                    result: result_str.to_string(),
                }),
            )
                .into_response()
        }
        Err(e) => {
            let retriable = e.is_retriable();
            let status = if retriable {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_REQUEST
            };
            (
                status,
                axum::Json(ErrorResponse {
                    code: e.rejection_code().as_str().to_string(),
                    error: e.to_string(),
                    retriable,
                    should_drop: e.should_drop(),
                }),
            )
                .into_response()
        }
    }
}

/// GET /api/v1/pool/stats — Pool statistics.
async fn pool_stats(State(state): State<Arc<RpcState>>) -> impl IntoResponse {
    axum::Json(state.pool.stats())
}

/// GET /api/v1/health — Health check.
async fn health() -> impl IntoResponse {
    axum::Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

/// Spawn the RPC server as a background task.
///
/// Returns a `JoinHandle` that resolves when the server shuts down.
pub fn spawn_rpc_server(
    pool: Arc<GhostPool>,
    config: &RpcConfig,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let router = build_router(pool, config);
    let addr = config.listen_addr;

    tokio::spawn(async move {
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => {
                info!(%addr, "RPC server listening");
                l
            }
            Err(e) => {
                error!(%addr, %e, "failed to bind RPC server");
                return;
            }
        };

        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await
            .unwrap_or_else(|e| error!(%e, "RPC server error"));

        info!("RPC server stopped");
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use axum::body::Body;
    use axum::http::Request;
    use ghostpool_chain::{BlockInfo, MockChainProvider};
    use ghostpool_commitments::{
        CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1, TxCommitInput,
    };
    use ghostpool_mempool::{PoolConfig, PoolStats};
    use ghostpool_primitives::*;
    use ghostpool_verifier::LeafVerifier;
    use ghostpool_verifier_backends::{InsecureFixtureVerifier, fixtures};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_pool() -> Arc<GhostPool> {
        let domain = DomainBinding::local();
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        Arc::new(
            GhostPool::new(
                PoolConfig::default().with_insecure_test_backends(),
                domain,
                chain,
                backend,
            )
            .unwrap(),
        )
    }

    fn make_valid_envelope(domain: &DomainBinding) -> TxEnvelope {
        let ciphertext = vec![1, 2, 3, 4];
        let payload = vec![0x02, 0xAA, 0xBB];
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x42));
        let anchor_block_hash = B256::repeat_byte(0xFF);
        let anchor = ChainAnchor::new(anchor_block_hash, 100, B256::ZERO, U256::from(10));
        let encryption_header =
            EncryptionHeader::new(1, B256::repeat_byte(0xA1), vec![0x01], vec![0x02, 0x03]);
        let meta = PublicMeta::new(21_000, U256::from(100u64), U256::from(2u64));
        let suite = Keccak256WireV1;
        let payload_commit = suite.payload_commitment(domain.chain_id, domain.version, &payload);
        let meta_commit = suite.public_meta_commitment(&meta);
        let ciphertext_commit = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &encryption_header,
            anchor: &anchor,
            public_meta_commitment: meta_commit,
            nullifier,
            payload_commitment: payload_commit,
            ciphertext: &ciphertext,
        });
        let protocol_hash = InsecureFixtureVerifier::new().protocol_hash().unwrap();
        let tx_commit = suite.tx_commit(TxCommitInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            protocol_hash,
            payload_commitment: payload_commit,
            ciphertext_commitment: ciphertext_commit,
            nullifier,
            public_meta_commitment: meta_commit,
            anchor: &anchor,
        });

        let inputs = ghostpool_primitives::LeafPublicInputs::new(
            nullifier,
            payload_commit,
            ciphertext_commit,
            meta_commit,
            tx_commit,
            anchor,
            domain.chain_id,
            protocol_hash,
            domain.version,
        );

        let leaf_proof = fixtures::make_insecure_leaf_proof(&inputs);

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .encryption_header(encryption_header)
            .payload_commitment(payload_commit)
            .ciphertext_commitment(ciphertext_commit)
            .nullifier(nullifier)
            .leaf_proof(leaf_proof)
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor(anchor)
            .chain_id(domain.chain_id)
            .protocol_version(domain.version)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn health_endpoint() {
        let pool = test_pool();
        let app = build_router(pool, &RpcConfig::default());

        let response = app
            .oneshot(Request::get("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let health: HealthResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(health.status, "ok");
    }

    #[tokio::test]
    async fn pool_stats_endpoint() {
        let pool = test_pool();
        let app = build_router(pool, &RpcConfig::default());

        let response = app
            .oneshot(
                Request::get("/api/v1/pool/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let stats: PoolStats = serde_json::from_str(&body).unwrap();
        assert_eq!(stats.verified_count, 0);
    }

    #[tokio::test]
    async fn submit_tx_and_stats_reflects_it() {
        let domain = DomainBinding::local();
        let pool = test_pool();
        let app = build_router(pool, &RpcConfig::default());

        let envelope = make_valid_envelope(&domain);

        let body = serde_json::to_vec(&envelope).unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/tx/submit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let submit: SubmitResponse = serde_json::from_str(&body).unwrap();
        assert!(submit.accepted);
        assert_eq!(submit.result, "verified");

        let response = app
            .oneshot(
                Request::get("/api/v1/pool/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let stats: PoolStats = serde_json::from_str(&body).unwrap();
        assert_eq!(stats.verified_count, 1);
    }

    #[tokio::test]
    async fn oversized_body_is_rejected_before_decode() {
        let pool = test_pool();
        let config = RpcConfig {
            max_body_bytes: 1024,
            ..RpcConfig::default()
        };
        let app = build_router(pool, &config);

        let oversized = vec![b'x'; 2048];
        let response = app
            .oneshot(
                Request::post("/api/v1/tx/submit")
                    .header("content-type", "application/json")
                    .body(Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn submit_error_returns_structured_rejection_code() {
        let domain = DomainBinding::local();
        let pool = test_pool();
        let app = build_router(pool, &RpcConfig::default());

        let mut envelope = make_valid_envelope(&domain);
        envelope.set_chain_id(1);

        let body = serde_json::to_vec(&envelope).unwrap();
        let response = app
            .oneshot(
                Request::post("/api/v1/tx/submit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let err: ErrorResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(err.code, "invalid_domain_binding");
        assert!(!err.retriable);
        assert!(err.should_drop);
    }
}
