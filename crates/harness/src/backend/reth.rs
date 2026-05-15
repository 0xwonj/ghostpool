//! Reth backend plan.

/// Placeholder for the future Reth-backed harness integration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RethBackendPlan {
    /// Human-readable plan label.
    pub label: String,
    /// Whether canonical update integration is implemented.
    pub canonical_updates: bool,
    /// Whether block-scoped confirmed-nullifier extraction is implemented.
    pub confirmed_nullifier_extraction: bool,
    /// Whether direct txpool or payload-builder handoff is implemented.
    pub direct_builder_integration: bool,
}

impl Default for RethBackendPlan {
    fn default() -> Self {
        Self {
            label: "reth".into(),
            canonical_updates: false,
            confirmed_nullifier_extraction: false,
            direct_builder_integration: false,
        }
    }
}
