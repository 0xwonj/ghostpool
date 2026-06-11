//! Seeded workload generation for paper evaluation scenarios.

use serde::{Deserialize, Serialize};

use crate::{ScheduledEvent, WorkloadEventKind, sort_events};

/// Arrival model used by a generated workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArrivalModel {
    /// Stable interval between arrivals.
    DeterministicInterval,
    /// Seeded exponential inter-arrival model.
    Poisson,
    /// Seeded short bursts separated by quiet gaps.
    Bursty,
    /// Replay caller-provided timestamps.
    Trace,
}

impl ArrivalModel {
    /// Stable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicInterval => "deterministic-interval",
            Self::Poisson => "poisson",
            Self::Bursty => "bursty",
            Self::Trace => "trace",
        }
    }
}

/// Transaction mix requested by a generated workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadMix {
    /// Fresh valid encrypted submissions.
    ValidFresh,
    /// Stale-anchor negative-path submissions.
    StaleAnchor,
    /// Duplicate-nullifier negative-path submissions.
    DuplicateNullifier,
    /// Invalid-proof negative-path submissions.
    InvalidProof,
    /// Replacement attempts.
    Replacement,
    /// Underpriced public-fee negative-path submissions.
    Underpriced,
    /// Bad ciphertext or binding negative-path submissions.
    MalformedCiphertext,
    /// Confirmed-nullifier resubmission.
    ConfirmedNullifierResubmission,
}

impl WorkloadMix {
    /// Stable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidFresh => "valid-fresh",
            Self::StaleAnchor => "stale-anchor",
            Self::DuplicateNullifier => "duplicate-nullifier",
            Self::InvalidProof => "invalid-proof",
            Self::Replacement => "replacement",
            Self::Underpriced => "underpriced",
            Self::MalformedCiphertext => "malformed-ciphertext",
            Self::ConfirmedNullifierResubmission => "confirmed-nullifier-resubmission",
        }
    }
}

/// Workload generator configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkloadGeneratorConfig {
    /// Target transaction arrivals.
    pub tx_count: usize,
    /// User population size.
    pub user_count: usize,
    /// Number of block slots to generate.
    pub blocks: u64,
    /// Logical block time.
    pub block_time_ms: u64,
    /// Arrival model.
    pub arrival_model: ArrivalModel,
    /// Optional arrival rate in transactions per second.
    pub arrival_rate_tps: Option<f64>,
    /// Transaction mix.
    pub mix: WorkloadMix,
    /// Deterministic seed.
    pub seed: u64,
    /// Bursty model burst size.
    pub burst_size: usize,
    /// Trace timestamps for trace workloads.
    pub trace_arrivals_ms: Vec<u64>,
}

impl WorkloadGeneratorConfig {
    /// Validate configuration.
    pub fn validate(&self) -> Result<(), WorkloadGenerationError> {
        if self.tx_count == 0 {
            return Err(WorkloadGenerationError::InvalidConfig(
                "workload requires tx_count > 0".into(),
            ));
        }
        if self.user_count == 0 {
            return Err(WorkloadGenerationError::InvalidConfig(
                "workload requires user_count > 0".into(),
            ));
        }
        if self.blocks == 0 {
            return Err(WorkloadGenerationError::InvalidConfig(
                "workload requires blocks > 0".into(),
            ));
        }
        if self.block_time_ms == 0 {
            return Err(WorkloadGenerationError::InvalidConfig(
                "workload requires block_time_ms > 0".into(),
            ));
        }
        if let Some(rate) = self.arrival_rate_tps
            && (!rate.is_finite() || rate <= 0.0)
        {
            return Err(WorkloadGenerationError::InvalidConfig(
                "arrival_rate_tps must be positive and finite".into(),
            ));
        }
        if self.arrival_model == ArrivalModel::Trace && self.trace_arrivals_ms.len() < self.tx_count
        {
            return Err(WorkloadGenerationError::InvalidConfig(
                "trace workload requires at least tx_count timestamps".into(),
            ));
        }
        Ok(())
    }
}

/// Generated event workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedWorkload {
    /// Stable workload label.
    pub label: String,
    /// Sorted events.
    pub events: Vec<ScheduledEvent>,
    /// Transaction arrival count.
    pub tx_arrivals: usize,
    /// Block slot count.
    pub block_slots: u64,
    /// Logical workload duration in milliseconds.
    pub duration_ms: u64,
    /// Arrival model label.
    pub arrival_model: String,
    /// Mix label.
    pub mix: String,
}

/// Workload generation error.
#[derive(Debug, thiserror::Error)]
pub enum WorkloadGenerationError {
    /// Invalid generator input.
    #[error("invalid workload generator config: {0}")]
    InvalidConfig(String),
}

/// Seeded workload generator.
pub struct WorkloadGenerator;

impl WorkloadGenerator {
    /// Generate a workload from the supplied config.
    pub fn generate(
        config: &WorkloadGeneratorConfig,
    ) -> Result<GeneratedWorkload, WorkloadGenerationError> {
        config.validate()?;
        let duration_ms = config.blocks.saturating_mul(config.block_time_ms);
        let per_tx_events = if config.arrival_model == ArrivalModel::Trace {
            4
        } else {
            3
        };
        let mut events = Vec::with_capacity(
            config
                .tx_count
                .saturating_mul(per_tx_events)
                .saturating_add((config.blocks as usize).saturating_mul(2)),
        );
        let mut sequence = 0u64;

        let arrivals = match config.arrival_model {
            ArrivalModel::DeterministicInterval => deterministic_arrivals(config, duration_ms),
            ArrivalModel::Poisson => poisson_arrivals(config, duration_ms),
            ArrivalModel::Bursty => bursty_arrivals(config, duration_ms),
            ArrivalModel::Trace => config
                .trace_arrivals_ms
                .iter()
                .copied()
                .take(config.tx_count)
                .collect(),
        };

        for (tx_index, at_ms) in arrivals.into_iter().enumerate() {
            let at_ms = normalize_arrival_ms(at_ms, config.block_time_ms, duration_ms);
            let user_index = tx_index % config.user_count;
            if config.arrival_model == ArrivalModel::Trace {
                events.push(
                    ScheduledEvent::new(
                        at_ms,
                        WorkloadEventKind::ReplayInput,
                        sequence,
                        format!("replay-input-{tx_index}"),
                    )
                    .with_tx_index(tx_index)
                    .with_user_index(user_index),
                );
                sequence += 1;
            }
            events.push(
                ScheduledEvent::new(
                    at_ms,
                    WorkloadEventKind::TxArrival,
                    sequence,
                    format!("tx-arrival-{tx_index}"),
                )
                .with_tx_index(tx_index)
                .with_user_index(user_index),
            );
            sequence += 1;
            events.push(
                ScheduledEvent::new(
                    at_ms,
                    WorkloadEventKind::ProofReady,
                    sequence,
                    format!("proof-ready-{tx_index}"),
                )
                .with_tx_index(tx_index)
                .with_user_index(user_index),
            );
            sequence += 1;
            events.push(
                ScheduledEvent::new(
                    at_ms,
                    WorkloadEventKind::VerifyReady,
                    sequence,
                    format!("verify-ready-{tx_index}"),
                )
                .with_tx_index(tx_index)
                .with_user_index(user_index),
            );
            sequence += 1;
        }

        for block in 0..config.blocks {
            let block_at_ms = (block + 1).saturating_mul(config.block_time_ms);
            events.push(
                ScheduledEvent::new(
                    block_at_ms,
                    WorkloadEventKind::BlockSlot,
                    sequence,
                    format!("block-slot-{block}"),
                )
                .with_block_number(block + 1),
            );
            sequence += 1;
            events.push(
                ScheduledEvent::new(
                    block_at_ms,
                    WorkloadEventKind::ChainEventReady,
                    sequence,
                    format!("chain-event-ready-{block}"),
                )
                .with_block_number(block + 1),
            );
            sequence += 1;
        }

        sort_events(&mut events);
        Ok(GeneratedWorkload {
            label: format!(
                "events:{}:{}:txs={}:blocks={}",
                config.arrival_model.as_str(),
                config.mix.as_str(),
                config.tx_count,
                config.blocks
            ),
            events,
            tx_arrivals: config.tx_count,
            block_slots: config.blocks,
            duration_ms,
            arrival_model: config.arrival_model.as_str().into(),
            mix: config.mix.as_str().into(),
        })
    }
}

fn deterministic_arrivals(config: &WorkloadGeneratorConfig, duration_ms: u64) -> Vec<u64> {
    let interval_ms = interval_ms(config, duration_ms);
    (0..config.tx_count)
        .map(|index| ((index as f64) * interval_ms).round() as u64)
        .collect()
}

fn normalize_arrival_ms(at_ms: u64, block_time_ms: u64, duration_ms: u64) -> u64 {
    let clamped = at_ms.min(duration_ms.saturating_sub(1));
    if clamped > 0 && clamped.is_multiple_of(block_time_ms) {
        clamped - 1
    } else {
        clamped
    }
}

fn poisson_arrivals(config: &WorkloadGeneratorConfig, duration_ms: u64) -> Vec<u64> {
    let rate = config
        .arrival_rate_tps
        .unwrap_or_else(|| default_rate_tps(config, duration_ms));
    let mut rng = Lcg::new(config.seed ^ 0xA5A5_5A5A_D3C1_BEEF);
    let mut now_ms = 0.0f64;
    let mut arrivals = Vec::with_capacity(config.tx_count);
    for _ in 0..config.tx_count {
        let u = rng
            .next_unit_interval()
            .clamp(f64::MIN_POSITIVE, 1.0 - f64::EPSILON);
        let delta_ms = (-(1.0 - u).ln() / rate) * 1000.0;
        arrivals.push(now_ms.round() as u64);
        now_ms += delta_ms.max(1.0);
    }
    arrivals
}

fn bursty_arrivals(config: &WorkloadGeneratorConfig, duration_ms: u64) -> Vec<u64> {
    let burst_size = config.burst_size.max(1);
    let bursts = config.tx_count.div_ceil(burst_size);
    let gap_ms = if bursts <= 1 {
        0
    } else {
        duration_ms / u64::try_from(bursts).unwrap_or(u64::MAX).max(1)
    };
    let mut arrivals = Vec::with_capacity(config.tx_count);
    for tx_index in 0..config.tx_count {
        let burst = tx_index / burst_size;
        arrivals.push(
            u64::try_from(burst)
                .unwrap_or(u64::MAX)
                .saturating_mul(gap_ms),
        );
    }
    arrivals
}

fn interval_ms(config: &WorkloadGeneratorConfig, duration_ms: u64) -> f64 {
    if let Some(rate) = config.arrival_rate_tps {
        1000.0 / rate
    } else {
        duration_ms.max(1) as f64 / config.tx_count.max(1) as f64
    }
}

fn default_rate_tps(config: &WorkloadGeneratorConfig, duration_ms: u64) -> f64 {
    let seconds = duration_ms.max(1) as f64 / 1000.0;
    config.tx_count.max(1) as f64 / seconds
}

#[derive(Debug, Clone)]
struct Lcg {
    state: u64,
}

impl Lcg {
    const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.state
    }

    fn next_unit_interval(&mut self) -> f64 {
        let value = self.next_u64() >> 11;
        value as f64 / ((1u64 << 53) as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> WorkloadGeneratorConfig {
        WorkloadGeneratorConfig {
            tx_count: 4,
            user_count: 2,
            blocks: 2,
            block_time_ms: 1_000,
            arrival_model: ArrivalModel::DeterministicInterval,
            arrival_rate_tps: None,
            mix: WorkloadMix::ValidFresh,
            seed: 7,
            burst_size: 2,
            trace_arrivals_ms: Vec::new(),
        }
    }

    #[test]
    fn deterministic_interval_generates_sorted_arrivals_and_block_slots() {
        let workload = WorkloadGenerator::generate(&base_config()).unwrap();

        assert_eq!(workload.tx_arrivals, 4);
        assert_eq!(workload.block_slots, 2);
        assert_eq!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::TxArrival)
                .count(),
            4
        );
        assert_eq!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::ProofReady)
                .count(),
            4
        );
        assert_eq!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::VerifyReady)
                .count(),
            4
        );
        assert_eq!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::ChainEventReady)
                .count(),
            2
        );
        assert!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::ChainEventReady)
                .all(|event| event.block_number.is_some())
        );
        assert!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::TxArrival)
                .all(|event| !event.at_ms.is_multiple_of(1_000) || event.at_ms == 0)
        );
        assert_eq!(
            workload.events.last().unwrap().kind,
            WorkloadEventKind::ChainEventReady
        );
    }

    #[test]
    fn poisson_is_seed_stable() {
        let mut config = base_config();
        config.arrival_model = ArrivalModel::Poisson;

        let first = WorkloadGenerator::generate(&config).unwrap();
        let second = WorkloadGenerator::generate(&config).unwrap();

        assert_eq!(first.events, second.events);
    }

    #[test]
    fn trace_requires_enough_timestamps() {
        let mut config = base_config();
        config.arrival_model = ArrivalModel::Trace;
        config.trace_arrivals_ms = vec![1, 2];

        assert!(WorkloadGenerator::generate(&config).is_err());
    }

    #[test]
    fn trace_workload_emits_replay_inputs_before_arrivals() {
        let mut config = base_config();
        config.arrival_model = ArrivalModel::Trace;
        config.trace_arrivals_ms = vec![10, 20, 30, 40];

        let workload = WorkloadGenerator::generate(&config).unwrap();

        assert_eq!(
            workload
                .events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::ReplayInput)
                .count(),
            4
        );
        let first_tx_events = workload
            .events
            .iter()
            .filter(|event| event.tx_index == Some(0))
            .map(|event| event.kind)
            .collect::<Vec<_>>();
        assert_eq!(
            first_tx_events,
            [
                WorkloadEventKind::ReplayInput,
                WorkloadEventKind::TxArrival,
                WorkloadEventKind::ProofReady,
                WorkloadEventKind::VerifyReady,
            ]
        );
    }
}
