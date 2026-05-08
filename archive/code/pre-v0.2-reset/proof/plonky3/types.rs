//! Proof serialization and deserialization for Plonky3 proofs.

use serde::{Deserialize, Serialize};

/// Serialized Plonky3 proof envelope.
///
/// Wraps the raw proof bytes along with metadata for verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializedProof {
    /// Raw proof bytes (commitment + FRI opening + PCS data).
    pub data: Vec<u8>,
    /// Number of AIR traces committed in this proof.
    pub num_traces: u32,
    /// Total trace width (number of columns across all AIRs).
    pub trace_width: u32,
    /// Log2 of the trace length used in proving.
    pub log_trace_len: u8,
}

impl SerializedProof {
    /// Estimated proof size in bytes.
    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// Check if the proof data is non-empty and has valid metadata.
    pub fn is_valid_structure(&self) -> bool {
        !self.data.is_empty() && self.num_traces > 0 && self.trace_width > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialized_proof_roundtrip() {
        let proof = SerializedProof {
            data: vec![1, 2, 3, 4, 5],
            num_traces: 1,
            trace_width: 128,
            log_trace_len: 16,
        };

        let json = serde_json::to_string(&proof).unwrap();
        let back: SerializedProof = serde_json::from_str(&json).unwrap();

        assert_eq!(back.data, proof.data);
        assert_eq!(back.num_traces, proof.num_traces);
        assert_eq!(back.trace_width, proof.trace_width);
        assert!(back.is_valid_structure());
    }

    #[test]
    fn empty_proof_invalid() {
        let proof = SerializedProof {
            data: vec![],
            num_traces: 0,
            trace_width: 0,
            log_trace_len: 0,
        };
        assert!(!proof.is_valid_structure());
    }
}
