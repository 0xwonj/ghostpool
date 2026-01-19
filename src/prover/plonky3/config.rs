//! Configuration for the Plonky3 backend.

use crate::prover::backend::BackendConfig;

/// Configuration for the Plonky3 proving system.
#[derive(Debug, Clone)]
pub struct Plonky3Config {
    /// Security level in bits (typically 100-128).
    pub security_bits: usize,

    /// Number of FRI queries.
    pub num_fri_queries: usize,

    /// Log of blowup factor (typically 3-4).
    pub log_blowup_factor: usize,

    /// Whether to compress proofs.
    pub compress_proofs: bool,

    /// Maximum trace length (log2).
    pub max_trace_log_length: usize,

    /// Number of parallel proving threads.
    pub num_threads: usize,

    /// Whether to use GPU acceleration (if available).
    pub use_gpu: bool,
}

impl Default for Plonky3Config {
    fn default() -> Self {
        Self {
            security_bits: 100,
            num_fri_queries: 33,
            log_blowup_factor: 3,
            compress_proofs: true,
            max_trace_log_length: 20, // 2^20 = 1M rows
            num_threads: num_cpus::get(),
            use_gpu: false,
        }
    }
}

impl Plonky3Config {
    /// Create a configuration optimized for speed (lower security).
    pub fn fast() -> Self {
        Self {
            security_bits: 80,
            num_fri_queries: 20,
            log_blowup_factor: 2,
            compress_proofs: false,
            max_trace_log_length: 16,
            num_threads: num_cpus::get(),
            use_gpu: false,
        }
    }

    /// Create a configuration optimized for security.
    pub fn secure() -> Self {
        Self {
            security_bits: 128,
            num_fri_queries: 50,
            log_blowup_factor: 4,
            compress_proofs: true,
            max_trace_log_length: 22,
            num_threads: num_cpus::get(),
            use_gpu: false,
        }
    }

    /// Create a configuration optimized for small proofs.
    pub fn compact() -> Self {
        Self {
            security_bits: 100,
            num_fri_queries: 33,
            log_blowup_factor: 4,
            compress_proofs: true,
            max_trace_log_length: 20,
            num_threads: num_cpus::get(),
            use_gpu: false,
        }
    }
}

impl BackendConfig for Plonky3Config {
    fn security_bits(&self) -> usize {
        self.security_bits
    }

    fn num_fri_queries(&self) -> usize {
        self.num_fri_queries
    }

    fn log_blowup_factor(&self) -> usize {
        self.log_blowup_factor
    }

    fn compress_proofs(&self) -> bool {
        self.compress_proofs
    }

    fn max_trace_log_length(&self) -> usize {
        self.max_trace_log_length
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Plonky3Config::default();
        assert_eq!(config.security_bits, 100);
        assert!(config.num_threads > 0);
    }

    #[test]
    fn test_fast_config() {
        let config = Plonky3Config::fast();
        assert!(config.security_bits < Plonky3Config::default().security_bits);
    }
}
