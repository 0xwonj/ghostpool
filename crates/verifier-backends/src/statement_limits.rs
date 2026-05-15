#[cfg(any(feature = "sp1", feature = "risc0"))]
use alloy_primitives::B256;
#[cfg(any(feature = "sp1", feature = "risc0"))]
use ghostpool_statement::{StatementLimits, statement_limits_hash};

#[cfg(any(feature = "sp1", feature = "risc0"))]
pub(crate) fn default_statement_limits_hash() -> B256 {
    statement_limits_hash(StatementLimits::default())
}
