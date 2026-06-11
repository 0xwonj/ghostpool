//! Deterministic logical event clock for paper workloads.

use std::{collections::VecDeque, time::Duration};

use serde::{Deserialize, Serialize};

/// Clock execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClockMode {
    /// Execute events in logical timestamp order without sleeping.
    Virtual,
    /// Sleep to match logical deltas between events.
    Realtime,
    /// Replay recorded events in recorded order.
    Replay,
}

impl ClockMode {
    /// Stable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Virtual => "virtual",
            Self::Realtime => "realtime",
            Self::Replay => "replay",
        }
    }
}

/// Paper workload event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadEventKind {
    /// A user transaction becomes available for client preparation.
    TxArrival,
    /// Prover output is ready.
    ProofReady,
    /// Verifier output is ready.
    VerifyReady,
    /// Canonical block slot boundary.
    BlockSlot,
    /// Chain backend event is ready for the scenario.
    ChainEventReady,
    /// Replay input record is ready.
    ReplayInput,
}

impl WorkloadEventKind {
    /// Stable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TxArrival => "tx-arrival",
            Self::ProofReady => "proof-ready",
            Self::VerifyReady => "verify-ready",
            Self::BlockSlot => "block-slot",
            Self::ChainEventReady => "chain-event-ready",
            Self::ReplayInput => "replay-input",
        }
    }

    const fn order(self) -> u8 {
        match self {
            Self::ReplayInput => 0,
            Self::TxArrival => 1,
            Self::ProofReady => 2,
            Self::VerifyReady => 3,
            Self::BlockSlot => 4,
            Self::ChainEventReady => 5,
        }
    }
}

/// One logical workload event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledEvent {
    /// Logical timestamp in milliseconds.
    pub at_ms: u64,
    /// Event kind.
    pub kind: WorkloadEventKind,
    /// Stable sequence number within the generated stream.
    pub sequence: u64,
    /// Human-readable label.
    pub label: String,
    /// Optional user index for transaction arrivals.
    pub user_index: Option<usize>,
    /// Optional transaction index for transaction arrivals.
    pub tx_index: Option<usize>,
    /// Optional block number for block and chain events.
    pub block_number: Option<u64>,
}

impl ScheduledEvent {
    /// Construct an event.
    pub fn new(
        at_ms: u64,
        kind: WorkloadEventKind,
        sequence: u64,
        label: impl Into<String>,
    ) -> Self {
        Self {
            at_ms,
            kind,
            sequence,
            label: label.into(),
            user_index: None,
            tx_index: None,
            block_number: None,
        }
    }

    /// Attach a user index.
    pub const fn with_user_index(mut self, user_index: usize) -> Self {
        self.user_index = Some(user_index);
        self
    }

    /// Attach a transaction index.
    pub const fn with_tx_index(mut self, tx_index: usize) -> Self {
        self.tx_index = Some(tx_index);
        self
    }

    /// Attach a block number.
    pub const fn with_block_number(mut self, block_number: u64) -> Self {
        self.block_number = Some(block_number);
        self
    }
}

/// Sort events by the paper-required deterministic key.
pub fn sort_events(events: &mut [ScheduledEvent]) {
    events.sort_by(|left, right| {
        left.at_ms
            .cmp(&right.at_ms)
            .then_with(|| left.kind.order().cmp(&right.kind.order()))
            .then_with(|| left.sequence.cmp(&right.sequence))
    });
}

/// Logical event driver.
#[derive(Debug, Clone)]
pub struct ClockDriver {
    mode: ClockMode,
    events: VecDeque<ScheduledEvent>,
    last_ms: u64,
}

impl ClockDriver {
    /// Build a driver and sort events into deterministic order.
    pub fn new(mode: ClockMode, mut events: Vec<ScheduledEvent>) -> Self {
        sort_events(&mut events);
        Self {
            mode,
            events: events.into(),
            last_ms: 0,
        }
    }

    /// Clock mode.
    pub const fn mode(&self) -> ClockMode {
        self.mode
    }

    /// Remaining event count.
    pub fn remaining(&self) -> usize {
        self.events.len()
    }

    /// Pop the next event, sleeping only in realtime mode.
    pub async fn next_event(&mut self) -> Option<ScheduledEvent> {
        let event = self.events.pop_front()?;
        if self.mode == ClockMode::Realtime && event.at_ms > self.last_ms {
            tokio::time::sleep(Duration::from_millis(event.at_ms - self.last_ms)).await;
        }
        self.last_ms = event.at_ms;
        Some(event)
    }

    /// Drain all remaining events without sleeping.
    pub fn drain_virtual(mut self) -> Vec<ScheduledEvent> {
        self.events.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_sort_by_time_kind_and_sequence() {
        let mut events = vec![
            ScheduledEvent::new(10, WorkloadEventKind::BlockSlot, 0, "block"),
            ScheduledEvent::new(10, WorkloadEventKind::TxArrival, 1, "arrival-b"),
            ScheduledEvent::new(5, WorkloadEventKind::VerifyReady, 0, "verify"),
            ScheduledEvent::new(10, WorkloadEventKind::TxArrival, 0, "arrival-a"),
        ];

        sort_events(&mut events);

        let labels = events
            .iter()
            .map(|event| event.label.as_str())
            .collect::<Vec<_>>();
        assert_eq!(labels, ["verify", "arrival-a", "arrival-b", "block"]);
    }

    #[test]
    fn virtual_driver_drains_sorted_events() {
        let events = vec![
            ScheduledEvent::new(2, WorkloadEventKind::BlockSlot, 1, "block"),
            ScheduledEvent::new(1, WorkloadEventKind::TxArrival, 0, "arrival"),
        ];
        let driver = ClockDriver::new(ClockMode::Virtual, events);

        let labels = driver
            .drain_virtual()
            .into_iter()
            .map(|event| event.label)
            .collect::<Vec<_>>();
        assert_eq!(labels, ["arrival", "block"]);
    }
}
