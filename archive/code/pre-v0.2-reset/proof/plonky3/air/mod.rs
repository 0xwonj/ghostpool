//! Core AIR framework for GhostPool multi-chip STARK proofs.
//!
//! Provides the abstractions for composing multiple chips into a single
//! batched STARK proof, following the SP1/OpenVM pattern.

pub mod bus;
pub mod chip;
pub mod composer;
pub mod util;

pub use bus::{BusId, Interaction, InteractionKind};
pub use chip::{GhostChip, TraceGenerator};
pub use composer::{ChipEntry, ChipLayout, compose_traces};
