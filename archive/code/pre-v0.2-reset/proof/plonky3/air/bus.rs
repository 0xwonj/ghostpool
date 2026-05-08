//! Cross-chip communication via LogUp lookup arguments.
//!
//! Buses enable verified data flow between chips without direct coupling.
//! A "send" interaction asserts a value exists; a "receive" provides the proof.
//! LogUp ensures the multiset of sends equals the multiset of receives per bus.

use core::fmt;

/// Bus identifier for cross-chip interactions.
///
/// Each bus carries a specific type of data (bytes, keccak states, etc.).
/// LogUp arguments enforce that total sends = total receives per bus.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BusId(pub u32);

impl BusId {
    /// Byte-level range proofs: values in [0, 256).
    pub const RANGE_CHECK: Self = Self(0);
    /// Keccak-f[1600] permutation: (state_in, state_out).
    pub const KECCAK: Self = Self(1);
    /// Non-native arithmetic: (a, b, op, result).
    pub const NONNATIVE: Self = Self(2);
    /// Native Poseidon2 hash permutation.
    pub const POSEIDON2: Self = Self(3);
}

impl fmt::Debug for BusId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::RANGE_CHECK => write!(f, "BusId::RANGE_CHECK"),
            Self::KECCAK => write!(f, "BusId::KECCAK"),
            Self::NONNATIVE => write!(f, "BusId::NONNATIVE"),
            Self::POSEIDON2 => write!(f, "BusId::POSEIDON2"),
            Self(id) => write!(f, "BusId({id})"),
        }
    }
}

impl fmt::Display for BusId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::RANGE_CHECK => write!(f, "range_check"),
            Self::KECCAK => write!(f, "keccak"),
            Self::NONNATIVE => write!(f, "nonnative"),
            Self::POSEIDON2 => write!(f, "poseidon2"),
            Self(id) => write!(f, "bus_{id}"),
        }
    }
}

/// Direction of a bus interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionKind {
    /// Consumer: "I need this lookup proved."
    Send,
    /// Provider: "I can prove this lookup."
    Receive,
}

/// A single interaction on a bus.
///
/// Generic over `E` so it works with both concrete field values
/// (during trace generation) and symbolic expressions (during AIR evaluation).
#[derive(Debug, Clone)]
pub struct Interaction<E> {
    /// Which bus this interaction targets.
    pub bus: BusId,
    /// Whether this is a send (consumer) or receive (provider).
    pub kind: InteractionKind,
    /// How many times this interaction occurs (usually 1).
    pub multiplicity: E,
    /// The tuple of values being sent/received.
    pub values: Vec<E>,
}

impl<E> Interaction<E> {
    /// Create a send interaction (consumer side).
    pub fn send(bus: BusId, multiplicity: E, values: Vec<E>) -> Self {
        Self {
            bus,
            kind: InteractionKind::Send,
            multiplicity,
            values,
        }
    }

    /// Create a receive interaction (provider side).
    pub fn receive(bus: BusId, multiplicity: E, values: Vec<E>) -> Self {
        Self {
            bus,
            kind: InteractionKind::Receive,
            multiplicity,
            values,
        }
    }

    /// Number of values in this interaction tuple.
    pub fn arity(&self) -> usize {
        self.values.len()
    }

    /// Whether this is a send interaction.
    pub fn is_send(&self) -> bool {
        self.kind == InteractionKind::Send
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_id_constants() {
        assert_eq!(BusId::RANGE_CHECK.0, 0);
        assert_eq!(BusId::KECCAK.0, 1);
        assert_eq!(BusId::NONNATIVE.0, 2);
        assert_eq!(BusId::POSEIDON2.0, 3);
    }

    #[test]
    fn bus_id_equality() {
        assert_eq!(BusId::RANGE_CHECK, BusId(0));
        assert_ne!(BusId::RANGE_CHECK, BusId::KECCAK);
    }

    #[test]
    fn bus_id_display() {
        assert_eq!(format!("{}", BusId::RANGE_CHECK), "range_check");
        assert_eq!(format!("{}", BusId::KECCAK), "keccak");
        assert_eq!(format!("{}", BusId(99)), "bus_99");
    }

    #[test]
    fn interaction_send() {
        let i = Interaction::send(BusId::RANGE_CHECK, 1u32, vec![42u32, 7]);
        assert!(i.is_send());
        assert_eq!(i.arity(), 2);
        assert_eq!(i.bus, BusId::RANGE_CHECK);
        assert_eq!(i.multiplicity, 1);
    }

    #[test]
    fn interaction_receive() {
        let i = Interaction::receive(BusId::KECCAK, 1u32, vec![0u32; 25]);
        assert!(!i.is_send());
        assert_eq!(i.arity(), 25);
        assert_eq!(i.kind, InteractionKind::Receive);
    }
}
