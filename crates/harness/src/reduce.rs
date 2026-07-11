//! Pure metric reducers over the runtime trace.
//!
//! Honesty contract: a reducer may consume ONLY the recorded trace plus the
//! [`ReduceContext`] (run identity, run dimensions, observed block count).
//! Reducers never query live protocol state — runtimes observe state by
//! emitting trace events at observation points, and every metric is a
//! recomputation from those events. Empty sample sets are hard errors.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{HarnessError, HarnessResult};
use crate::metrics::{self, MetricRow, metric_row};
use crate::runtime::events;
use crate::runtime::trace::{RuntimeEvent, RuntimeTrace};

/// Inputs a reducer is allowed to see besides the trace itself.
pub struct ReduceContext<'a> {
    pub run_id: &'a str,
    pub dimensions: &'a BTreeMap<String, String>,
    /// Count of `block_projected` events ([`observed_blocks`]).
    pub observed_blocks: u64,
}

/// Count of projected blocks recorded in the trace.
pub fn observed_blocks(trace: &RuntimeTrace) -> u64 {
    trace.events_of_kind(events::BLOCK_PROJECTED).count() as u64
}

/// `admission-load` family: throughput, backlog, and per-operation service
/// times reduced from the steady-arrivals trace.
pub fn admission_load_metrics(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
) -> HarnessResult<Vec<MetricRow>> {
    let dimensions = family_dimensions(ctx, "admission-load", "generated-eip1559");
    if ctx.observed_blocks == 0 {
        return Err(HarnessError::InvalidMetric(format!(
            "throughput_per_block for {} requires at least one block_projected event",
            ctx.run_id
        )));
    }
    let included = count(trace, events::INCLUDED);
    let inclusion_delays = inclusion_delay_blocks(trace, None)?;
    let admission_walls = numeric_field_values(trace, events::ADMITTED, "wall_us")?;
    let verify_walls = verify_wall_samples(trace)?;
    let backlog = numeric_field_values(trace, events::CANDIDATE_SNAPSHOT, "candidate_count")?;
    let run_id = ctx.run_id;

    let metric_values = [
        ("submitted_count", count(trace, events::SUBMITTED), "tx"),
        ("admitted_count", count(trace, events::ADMITTED), "tx"),
        ("rejected_count", count(trace, events::REJECTED), "tx"),
        ("included_count", included, "tx"),
        (
            "selected_count",
            count(trace, events::CANDIDATE_SELECTED),
            "tx",
        ),
        (
            "confirmed_count",
            count(trace, events::CONFIRMED_ARTIFACT),
            "tx",
        ),
        ("evicted_count", count(trace, events::EVICTED), "tx"),
        (
            "throughput_per_block",
            included / ctx.observed_blocks as f64,
            "tx/block",
        ),
        (
            "avg_backlog",
            metrics::named_mean("avg_backlog", run_id, &backlog)?,
            "tx",
        ),
        (
            "max_backlog",
            metrics::named_max("max_backlog", run_id, &backlog)?,
            "tx",
        ),
        ("final_pool_size", final_pool_size(trace, run_id)?, "tx"),
        (
            "inclusion_delay_p95_blocks",
            metrics::named_percentile(
                "inclusion_delay_p95_blocks",
                run_id,
                &inclusion_delays,
                0.95,
            )?,
            "blocks",
        ),
        (
            "inclusion_delay_sample_count",
            inclusion_delays.len() as f64,
            "samples",
        ),
        (
            "admission_wall_us_p50",
            metrics::named_percentile("admission_wall_us_p50", run_id, &admission_walls, 0.50)?,
            "us",
        ),
        (
            "admission_wall_us_p90",
            metrics::named_percentile("admission_wall_us_p90", run_id, &admission_walls, 0.90)?,
            "us",
        ),
        (
            "admission_wall_us_p95",
            metrics::named_percentile("admission_wall_us_p95", run_id, &admission_walls, 0.95)?,
            "us",
        ),
        (
            "admission_wall_us_p99",
            metrics::named_percentile("admission_wall_us_p99", run_id, &admission_walls, 0.99)?,
            "us",
        ),
        (
            "admission_wall_us_sample_count",
            admission_walls.len() as f64,
            "samples",
        ),
        (
            "verify_wall_us_p50",
            metrics::named_percentile("verify_wall_us_p50", run_id, &verify_walls, 0.50)?,
            "us",
        ),
        (
            "verify_wall_us_p95",
            metrics::named_percentile("verify_wall_us_p95", run_id, &verify_walls, 0.95)?,
            "us",
        ),
        (
            "verify_wall_us_sample_count",
            verify_walls.len() as f64,
            "samples",
        ),
    ];

    rows(ctx, &dimensions, metric_values)
}

/// `invalid-workload` family: rejection boundaries, avoided verifier work,
/// valid-traffic latency under attack, and per-rejection-code service times.
pub fn invalid_workload_metrics(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
) -> HarnessResult<Vec<MetricRow>> {
    let rejection_class = ctx
        .dimensions
        .get("workload_rejection_class")
        .cloned()
        .ok_or_else(|| {
            HarnessError::InvalidMetric(format!(
                "invalid-workload reduction for {} requires the workload_rejection_class dimension",
                ctx.run_id
            ))
        })?;
    let mut dimensions = family_dimensions(ctx, "invalid-workload", "invalid-mix");
    dimensions.insert("rejection_class".into(), rejection_class.clone());

    let submitted = count(trace, events::SUBMITTED);
    if submitted == 0.0 {
        return Err(HarnessError::InvalidMetric(format!(
            "invalid-workload reduction for {} saw zero submitted events",
            ctx.run_id
        )));
    }
    let valid = count_with_field(trace, events::SUBMITTED, "class", "valid");
    let class_rejections =
        count_with_field(trace, events::REJECTED, "rejection_class", &rejection_class);
    let pre_proof = trace
        .events_of_kind(events::REJECTED)
        .filter(|event| field_is(event, "class", "invalid"))
        .filter(|event| field_is(event, "boundary", "pre-proof"))
        .count() as f64;
    let post_proof = trace
        .events_of_kind(events::REJECTED)
        .filter(|event| field_is(event, "class", "invalid"))
        .filter(|event| !field_is(event, "boundary", "pre-proof"))
        .count() as f64;
    let valid_latencies = inclusion_delay_blocks(trace, Some("valid"))?;
    let valid_admission_walls = trace
        .events_of_kind(events::ADMITTED)
        .filter(|event| field_is(event, "class", "valid"))
        .map(|event| parse_field(event, "wall_us"))
        .collect::<HarnessResult<Vec<_>>>()?;
    let invalid_admitted = count_with_field(trace, events::ADMITTED, "class", "invalid");
    // Same-slot equivocation replacements observed as admitted events with
    // `result=replaced` (the equivocation-replacement class succeeds by
    // design; other classes leave this at zero).
    let replacements = count_with_field(trace, events::ADMITTED, "result", "replaced");

    let metric_values = [
        ("submitted_count", submitted, "tx"),
        ("valid_count", valid, "tx"),
        ("rejected_count", count(trace, events::REJECTED), "tx"),
        ("rejection_count", class_rejections, "tx"),
        ("pre_proof_rejection_count", pre_proof, "tx"),
        ("post_proof_rejection_count", post_proof, "tx"),
        (
            "valid_latency_under_attack_blocks",
            metrics::named_percentile(
                "valid_latency_under_attack_blocks",
                ctx.run_id,
                &valid_latencies,
                0.95,
            )?,
            "blocks",
        ),
        (
            "valid_latency_sample_count",
            valid_latencies.len() as f64,
            "samples",
        ),
        (
            "valid_admission_wall_us_p95",
            metrics::named_percentile(
                "valid_admission_wall_us_p95",
                ctx.run_id,
                &valid_admission_walls,
                0.95,
            )?,
            "us",
        ),
        (
            "valid_admission_wall_us_sample_count",
            valid_admission_walls.len() as f64,
            "samples",
        ),
        ("replacement_observed_count", replacements, "tx"),
        ("avoided_verifier_work", pre_proof, "verifications"),
        (
            "builder_visible_candidate_pollution",
            invalid_admitted / submitted,
            "fraction",
        ),
    ];

    let mut output = rows(ctx, &dimensions, metric_values)?;
    output.extend(reject_wall_rows(trace, ctx, &dimensions)?);
    Ok(output)
}

/// `nullifier-conflict` family: duplicate-slot attempt outcomes.
pub fn nullifier_conflict_metrics(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
) -> HarnessResult<Vec<MetricRow>> {
    let dimensions = duplicate_slot_dimensions(ctx);

    let metric_values = [
        (
            "nullifier_attempt_count",
            count(trace, events::SUBMITTED),
            "tx",
        ),
        (
            "nullifier_admitted_count",
            count(trace, events::ADMITTED),
            "tx",
        ),
        (
            "nullifier_conflict_rejection_count",
            count_with_field(
                trace,
                events::REJECTED,
                "rejection_class",
                "duplicate-resubmission",
            ),
            "tx",
        ),
    ];

    rows(ctx, &dimensions, metric_values)
}

/// Shared-namespace observations for duplicate-slot runs, emitted alongside
/// [`nullifier_conflict_metrics`] in the `nullifier-conflict` family.
///
/// All three values reduce from slot-consuming `confirmed_artifact` events:
/// `namespace_paths_observed` is the count of DISTINCT `path` values (1.0
/// for an encrypted-only run, 2.0 once any slot is consumed through the
/// plaintext-DLEQ path) — even the encrypted-only value is an observation,
/// not an asserted constant.
pub fn namespace_metrics(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
) -> HarnessResult<Vec<MetricRow>> {
    let dimensions = duplicate_slot_dimensions(ctx);

    let mut paths = BTreeSet::new();
    for event in trace.events_of_kind(events::CONFIRMED_ARTIFACT) {
        paths.insert(required_field(event, "path")?.to_owned());
    }
    if paths.is_empty() {
        return Err(HarnessError::InvalidMetric(format!(
            "namespace reduction for {} saw zero slot-consuming confirmed_artifact events",
            ctx.run_id
        )));
    }
    let plaintext_confirmed =
        count_with_field(trace, events::CONFIRMED_ARTIFACT, "path", "plaintext-dleq");
    let pending_removed = trace
        .events_of_kind(events::CONFIRMED_ARTIFACT)
        .filter(|event| field_is(event, "path", "plaintext-dleq"))
        .filter(|event| field_is(event, "encrypted_pending_removed", "true"))
        .count() as f64;

    let mut metric_values = vec![
        ("namespace_paths_observed", paths.len() as f64, "paths"),
        ("plaintext_confirmed_count", plaintext_confirmed, "tx"),
        (
            "encrypted_pending_removed_by_plaintext_count",
            pending_removed,
            "tx",
        ),
    ];

    // DLEQ certificate costs, recorded per plaintext_certificate_observed
    // event: the client-side certificate proving wall time and the
    // validator-side verification wall time (canonical tx decode, signer
    // recovery, certificate/tx agreement, Chaum-Pedersen check). Present only
    // when the run consumed slots through the plaintext path, so encrypted-only
    // duplicate-slot runs reduce exactly as before.
    let prove_us = numeric_field_values(
        trace,
        events::PLAINTEXT_CERTIFICATE_OBSERVED,
        "dleq_prove_us",
    )?;
    let verify_us = numeric_field_values(
        trace,
        events::PLAINTEXT_CERTIFICATE_OBSERVED,
        "dleq_verify_us",
    )?;
    if !prove_us.is_empty() && !verify_us.is_empty() {
        let run_id = ctx.run_id;
        metric_values.extend([
            (
                "dleq_certificate_count",
                prove_us.len() as f64,
                "certificates",
            ),
            (
                "dleq_prove_mean_us",
                metrics::named_mean("dleq_prove_mean_us", run_id, &prove_us)?,
                "us",
            ),
            (
                "dleq_prove_p50_us",
                metrics::named_percentile("dleq_prove_p50_us", run_id, &prove_us, 0.50)?,
                "us",
            ),
            (
                "dleq_prove_max_us",
                metrics::named_max("dleq_prove_max_us", run_id, &prove_us)?,
                "us",
            ),
            (
                "dleq_verify_mean_us",
                metrics::named_mean("dleq_verify_mean_us", run_id, &verify_us)?,
                "us",
            ),
            (
                "dleq_verify_p50_us",
                metrics::named_percentile("dleq_verify_p50_us", run_id, &verify_us, 0.50)?,
                "us",
            ),
            (
                "dleq_verify_max_us",
                metrics::named_max("dleq_verify_max_us", run_id, &verify_us)?,
                "us",
            ),
        ]);
    }

    rows(ctx, &dimensions, metric_values)
}

/// Dimensions shared by every duplicate-slot (`nullifier-conflict` family)
/// reducer, so their rows group into one figure-input record.
fn duplicate_slot_dimensions(ctx: &ReduceContext) -> BTreeMap<String, String> {
    let mut dimensions = family_dimensions(ctx, "nullifier-conflict", "duplicate-slot");
    dimensions.insert(
        "plaintext_compatible".into(),
        ctx.dimensions
            .get("workload_include_plaintext_compatible")
            .cloned()
            .unwrap_or_else(|| "0".into()),
    );
    dimensions
}

/// `retention-reorg` family: confirmed-store retention/pruning/rollback and
/// verified-pool eviction, reduced from `retention_observed` + `evicted`
/// observation events.
pub fn retention_metrics(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
) -> HarnessResult<Vec<MetricRow>> {
    let dimensions = family_dimensions(ctx, "retention-reorg", "retention-trace");

    let initially_confirmed =
        retention_phase_field(trace, ctx.run_id, "initial-confirmation", "confirmed_count")?;
    let retained = retention_phase_field(trace, ctx.run_id, "post-prune", "confirmed_count")?;
    let post_reorg_tracked =
        retention_phase_field(trace, ctx.run_id, "post-reorg", "tracked_count")?;
    let post_reorg_confirmed =
        retention_phase_field(trace, ctx.run_id, "post-reorg", "confirmed_count")?;

    let metric_values = [
        ("confirmed_store_retained", retained, "tx"),
        (
            "confirmed_store_pruned",
            (initially_confirmed - retained).max(0.0),
            "tx",
        ),
        (
            "confirmed_store_rolled_back",
            (post_reorg_tracked - post_reorg_confirmed).max(0.0),
            "tx",
        ),
        (
            "verified_pool_evicted_count",
            count(trace, events::EVICTED),
            "tx",
        ),
        ("final_pool_size", final_pool_size(trace, ctx.run_id)?, "tx"),
    ];

    rows(ctx, &dimensions, metric_values)
}

/// `opening-lifecycle` family: §10.3 opening state machine counts plus
/// `apply_opening` service times.
///
/// Observation sources per state:
/// - `opened_valid` / `opened_invalid_ciphertext` /
///   `opened_invalid_payload_commitment`: `opening_applied` events (real
///   `pool.apply_opening` outcomes, `state` field).
/// - `admitted_pre_decryption`: `opening_state_observed` events — the
///   implicit initial state recorded for entries deliberately left unopened.
/// - `expired_unopened`: sum of the `expired_unopened` summary field over
///   `block_projected` and `reorg_applied` chain events. The pool marks
///   `ExpiredUnopened` and removes the entry in the same chain-event tick,
///   so the per-event count is the only observable; the same entries also
///   surface as `evicted` events (counted in `evicted_count`).
///
/// Any of the four exercised states with a zero count is a hard error: the
/// run failed to demonstrate the state machine.
pub fn opening_metrics(trace: &RuntimeTrace, ctx: &ReduceContext) -> HarnessResult<Vec<MetricRow>> {
    let mut dimensions = family_dimensions(ctx, "opening-lifecycle", "generated-eip1559");
    // Claim boundary: `opened_invalid_payload_commitment` is demonstrated
    // through the abstract no-binding adapter tier only — the production
    // ECIES in-statement binding excludes that state by construction.
    dimensions.insert(
        "opening_adapter_tiers".into(),
        "secp256k1-ecies+abstract-no-binding".into(),
    );

    let state_count =
        |state: &str| count_with_field(trace, events::OPENING_APPLIED, "state", state);
    let opened_valid = state_count("opened_valid");
    let opened_invalid_ciphertext = state_count("opened_invalid_ciphertext");
    let opened_invalid_payload_commitment = state_count("opened_invalid_payload_commitment");
    let admitted_pre_decryption = count_with_field(
        trace,
        events::OPENING_STATE_OBSERVED,
        "state",
        "admitted_pre_decryption",
    );
    let expired_unopened =
        numeric_field_values(trace, events::BLOCK_PROJECTED, "expired_unopened")?
            .iter()
            .chain(numeric_field_values(trace, events::REORG_APPLIED, "expired_unopened")?.iter())
            .sum::<f64>();

    for (state, observed) in [
        ("opened_valid", opened_valid),
        ("opened_invalid_ciphertext", opened_invalid_ciphertext),
        (
            "opened_invalid_payload_commitment",
            opened_invalid_payload_commitment,
        ),
        ("expired_unopened", expired_unopened),
    ] {
        if observed == 0.0 {
            return Err(HarnessError::InvalidMetric(format!(
                "opening-lifecycle reduction for {} observed zero `{state}` entries; \
                 the run failed to demonstrate the §10.3 state machine",
                ctx.run_id
            )));
        }
    }

    let opening_walls = numeric_field_values(trace, events::OPENING_APPLIED, "wall_us")?;

    let metric_values = [
        ("opened_valid_count", opened_valid, "tx"),
        (
            "opened_invalid_ciphertext_count",
            opened_invalid_ciphertext,
            "tx",
        ),
        (
            "opened_invalid_payload_commitment_count",
            opened_invalid_payload_commitment,
            "tx",
        ),
        ("expired_unopened_count", expired_unopened, "tx"),
        (
            "admitted_pre_decryption_count",
            admitted_pre_decryption,
            "tx",
        ),
        ("evicted_count", count(trace, events::EVICTED), "tx"),
        (
            "opening_wall_us_p95",
            metrics::named_percentile("opening_wall_us_p95", ctx.run_id, &opening_walls, 0.95)?,
            "us",
        ),
        (
            "opening_wall_us_sample_count",
            opening_walls.len() as f64,
            "samples",
        ),
    ];

    rows(ctx, &dimensions, metric_values)
}

/// `bandwidth-overhead` family: mean observed sizes of every artifact class
/// crossing the wire, reduced from prepared / selected / confirmed events.
pub fn bandwidth_metrics(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
) -> HarnessResult<Vec<MetricRow>> {
    let mut dimensions = family_dimensions(ctx, "bandwidth-overhead", "generated-eip1559");
    dimensions.insert("bandwidth_source".into(), "runtime-trace".into());

    let components = [
        ("ciphertext_bytes", events::PREPARED, "ciphertext_bytes"),
        ("public_input_bytes", events::PREPARED, "public_input_bytes"),
        ("proof_bytes", events::PREPARED, "proof_bytes"),
        ("envelope_bytes", events::PREPARED, "envelope_bytes"),
        (
            "baseline_signed_tx_bytes",
            events::PREPARED,
            "baseline_signed_tx_bytes",
        ),
        (
            "builder_visible_candidate_bytes",
            events::CANDIDATE_SELECTED,
            "candidate_wire_bytes",
        ),
        (
            "confirmed_nullifier_artifact_bytes",
            events::CONFIRMED_ARTIFACT,
            "confirmed_nullifier_artifact_bytes",
        ),
    ];

    let mut output = Vec::with_capacity(components.len() + 1);
    let mut prepared_samples = 0usize;
    for (metric, kind, field) in components {
        let samples = numeric_field_values(trace, kind, field)?;
        if metric == "envelope_bytes" {
            prepared_samples = samples.len();
        }
        let value = metrics::named_mean(metric, ctx.run_id, &samples)?;
        output.push(metric_row(ctx.run_id, metric, value, "bytes", &dimensions)?);
    }
    output.push(metric_row(
        ctx.run_id,
        "bandwidth_sample_count",
        prepared_samples as f64,
        "samples",
        &dimensions,
    )?);
    Ok(output)
}

fn reject_wall_rows(
    trace: &RuntimeTrace,
    ctx: &ReduceContext,
    dimensions: &BTreeMap<String, String>,
) -> HarnessResult<Vec<MetricRow>> {
    let mut by_code: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for event in trace.events_of_kind(events::REJECTED) {
        let code = required_field(event, "rejection_code")?;
        by_code
            .entry(code.to_owned())
            .or_default()
            .push(parse_field(event, "wall_us")?);
    }

    let mut output = Vec::with_capacity(by_code.len() * 2);
    for (code, walls) in by_code {
        let mut code_dimensions = dimensions.clone();
        code_dimensions.insert("rejection_code".into(), code.clone());
        output.push(metric_row(
            ctx.run_id,
            "reject_wall_us_p95",
            metrics::named_percentile(
                &format!("reject_wall_us_p95[{code}]"),
                ctx.run_id,
                &walls,
                0.95,
            )?,
            "us",
            &code_dimensions,
        )?);
        output.push(metric_row(
            ctx.run_id,
            "reject_wall_us_sample_count",
            walls.len() as f64,
            "samples",
            &code_dimensions,
        )?);
    }
    Ok(output)
}

/// Logical-block delays between each transaction's `admitted` and `included`
/// events, joined on `tx_index`. `class` filters on the ADMITTED `class`
/// field when given.
fn inclusion_delay_blocks(trace: &RuntimeTrace, class: Option<&str>) -> HarnessResult<Vec<f64>> {
    let mut admitted_blocks: BTreeMap<u64, u64> = BTreeMap::new();
    for event in trace.events_of_kind(events::ADMITTED) {
        if let Some(class) = class
            && !field_is(event, "class", class)
        {
            continue;
        }
        admitted_blocks.insert(event_tx_index(event)?, event_block_number(event)?);
    }

    let mut delays = Vec::new();
    for event in trace.events_of_kind(events::INCLUDED) {
        let tx_index = event_tx_index(event)?;
        if let Some(admitted_block) = admitted_blocks.get(&tx_index) {
            delays.push(event_block_number(event)? as f64 - *admitted_block as f64);
        }
    }
    Ok(delays)
}

fn verify_wall_samples(trace: &RuntimeTrace) -> HarnessResult<Vec<f64>> {
    let mut samples = numeric_field_values(trace, events::ADMITTED, "verify_us")?;
    samples.extend(numeric_field_values(trace, events::REJECTED, "verify_us")?);
    Ok(samples)
}

fn final_pool_size(trace: &RuntimeTrace, run_id: &str) -> HarnessResult<f64> {
    let event = trace
        .events_of_kind(events::BLOCK_PROJECTED)
        .last()
        .ok_or_else(|| {
            HarnessError::InvalidMetric(format!(
                "final_pool_size for {run_id} requires a block_projected event"
            ))
        })?;
    parse_field(event, "pool_size")
}

fn retention_phase_field(
    trace: &RuntimeTrace,
    run_id: &str,
    phase: &str,
    field: &str,
) -> HarnessResult<f64> {
    let event = trace
        .events_of_kind(events::RETENTION_OBSERVED)
        .filter(|event| field_is(event, "phase", phase))
        .last()
        .ok_or_else(|| {
            HarnessError::InvalidMetric(format!(
                "retention reduction for {run_id} is missing a retention_observed event for phase `{phase}`"
            ))
        })?;
    parse_field(event, field)
}

fn family_dimensions(
    ctx: &ReduceContext,
    family: &str,
    input_set: &str,
) -> BTreeMap<String, String> {
    let mut dimensions = ctx.dimensions.clone();
    dimensions.insert("metric_family".into(), family.to_owned());
    dimensions.insert("input_set".into(), input_set.to_owned());
    dimensions
}

fn rows(
    ctx: &ReduceContext,
    dimensions: &BTreeMap<String, String>,
    values: impl IntoIterator<Item = (&'static str, f64, &'static str)>,
) -> HarnessResult<Vec<MetricRow>> {
    values
        .into_iter()
        .map(|(metric, value, unit)| metric_row(ctx.run_id, metric, value, unit, dimensions))
        .collect()
}

fn count(trace: &RuntimeTrace, kind: &str) -> f64 {
    trace.events_of_kind(kind).count() as f64
}

fn count_with_field(trace: &RuntimeTrace, kind: &str, field: &str, value: &str) -> f64 {
    trace
        .events_of_kind(kind)
        .filter(|event| field_is(event, field, value))
        .count() as f64
}

fn field_is(event: &RuntimeEvent, field: &str, value: &str) -> bool {
    event.fields.get(field).map(String::as_str) == Some(value)
}

/// Numeric values of `field` over all events of `kind`. Events without the
/// field are skipped (e.g. `verify_us` on pre-proof rejections); a present
/// but unparsable value is a hard error.
fn numeric_field_values(trace: &RuntimeTrace, kind: &str, field: &str) -> HarnessResult<Vec<f64>> {
    trace
        .events_of_kind(kind)
        .filter(|event| event.fields.contains_key(field))
        .map(|event| parse_field(event, field))
        .collect()
}

fn required_field<'a>(event: &'a RuntimeEvent, field: &str) -> HarnessResult<&'a str> {
    event.fields.get(field).map(String::as_str).ok_or_else(|| {
        HarnessError::InvalidMetric(format!(
            "{} event {} is missing required field `{field}`",
            event.kind, event.sequence
        ))
    })
}

fn parse_field(event: &RuntimeEvent, field: &str) -> HarnessResult<f64> {
    let raw = required_field(event, field)?;
    raw.parse::<f64>().map_err(|_| {
        HarnessError::InvalidMetric(format!(
            "{} event {} field `{field}` is not numeric: `{raw}`",
            event.kind, event.sequence
        ))
    })
}

fn event_tx_index(event: &RuntimeEvent) -> HarnessResult<u64> {
    event.tx_index.ok_or_else(|| {
        HarnessError::InvalidMetric(format!(
            "{} event {} is missing tx_index",
            event.kind, event.sequence
        ))
    })
}

fn event_block_number(event: &RuntimeEvent) -> HarnessResult<u64> {
    event.block_number.ok_or_else(|| {
        HarnessError::InvalidMetric(format!(
            "{} event {} is missing block_number",
            event.kind, event.sequence
        ))
    })
}

#[cfg(test)]
mod tests {
    use crate::runtime::trace::EventRef;

    use super::*;

    fn push(
        trace: &mut RuntimeTrace,
        kind: &str,
        tx_index: Option<u64>,
        block_number: Option<u64>,
        fields: &[(&str, &str)],
    ) {
        trace.push(
            kind.to_owned(),
            EventRef {
                logical_time: block_number.unwrap_or(0),
                block_number,
                tx_index,
                user_index: None,
            },
            fields
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        );
    }

    fn context<'a>(
        run_id: &'a str,
        dimensions: &'a BTreeMap<String, String>,
        trace: &RuntimeTrace,
    ) -> ReduceContext<'a> {
        ReduceContext {
            run_id,
            dimensions,
            observed_blocks: observed_blocks(trace),
        }
    }

    fn admitted_fields<'a>() -> Vec<(&'a str, &'a str)> {
        vec![
            ("class", "valid"),
            ("wall_us", "120.5"),
            ("verify_us", "40.25"),
        ]
    }

    #[test]
    fn admission_reduction_errors_on_empty_inclusion_samples() {
        let mut trace = RuntimeTrace::new("run-empty", "test");
        push(&mut trace, events::SUBMITTED, Some(0), Some(0), &[]);
        push(
            &mut trace,
            events::ADMITTED,
            Some(0),
            Some(0),
            &admitted_fields(),
        );
        push(
            &mut trace,
            events::CANDIDATE_SNAPSHOT,
            None,
            Some(0),
            &[("candidate_count", "1")],
        );
        push(
            &mut trace,
            events::BLOCK_PROJECTED,
            None,
            Some(1),
            &[("pool_size", "1"), ("empty", "false")],
        );

        let dimensions = BTreeMap::new();
        let ctx = context("run-empty", &dimensions, &trace);
        let error = admission_load_metrics(&trace, &ctx).expect_err("no inclusions must error");

        assert!(
            error.to_string().contains("inclusion_delay"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn admission_throughput_divides_by_observed_blocks() {
        let mut trace = RuntimeTrace::new("run-throughput", "test");
        for tx_index in 0..4_u64 {
            push(&mut trace, events::SUBMITTED, Some(tx_index), Some(0), &[]);
            push(
                &mut trace,
                events::ADMITTED,
                Some(tx_index),
                Some(0),
                &admitted_fields(),
            );
        }
        for block in 1..=3_u64 {
            push(
                &mut trace,
                events::CANDIDATE_SNAPSHOT,
                None,
                Some(block - 1),
                &[("candidate_count", "2")],
            );
            push(
                &mut trace,
                events::BLOCK_PROJECTED,
                None,
                Some(block),
                &[("pool_size", "0"), ("empty", "false")],
            );
        }
        for tx_index in 0..4_u64 {
            push(&mut trace, events::INCLUDED, Some(tx_index), Some(2), &[]);
        }

        let dimensions = BTreeMap::new();
        let ctx = context("run-throughput", &dimensions, &trace);
        assert_eq!(ctx.observed_blocks, 3);
        let rows = admission_load_metrics(&trace, &ctx).unwrap();
        let throughput = rows
            .iter()
            .find(|row| row.metric == "throughput_per_block")
            .unwrap();

        assert_eq!(throughput.value, 4.0 / 3.0);
        let wall_count = rows
            .iter()
            .find(|row| row.metric == "admission_wall_us_sample_count")
            .unwrap();
        assert_eq!(wall_count.value, 4.0);
    }

    #[test]
    fn retention_reduction_counts_eviction_events() {
        let mut trace = RuntimeTrace::new("run-retention", "test");
        push(
            &mut trace,
            events::RETENTION_OBSERVED,
            None,
            Some(2),
            &[
                ("phase", "initial-confirmation"),
                ("tracked_count", "4"),
                ("confirmed_count", "4"),
            ],
        );
        push(
            &mut trace,
            events::RETENTION_OBSERVED,
            None,
            Some(6),
            &[
                ("phase", "post-prune"),
                ("tracked_count", "4"),
                ("confirmed_count", "1"),
            ],
        );
        push(
            &mut trace,
            events::RETENTION_OBSERVED,
            None,
            Some(8),
            &[
                ("phase", "post-reorg"),
                ("tracked_count", "2"),
                ("confirmed_count", "0"),
            ],
        );
        push(&mut trace, events::EVICTED, None, Some(6), &[]);
        push(&mut trace, events::EVICTED, None, Some(7), &[]);
        push(
            &mut trace,
            events::BLOCK_PROJECTED,
            None,
            Some(8),
            &[("pool_size", "5"), ("empty", "true")],
        );

        let dimensions = BTreeMap::new();
        let ctx = context("run-retention", &dimensions, &trace);
        let rows = retention_metrics(&trace, &ctx).unwrap();
        let value = |metric: &str| rows.iter().find(|row| row.metric == metric).unwrap().value;

        assert_eq!(value("verified_pool_evicted_count"), 2.0);
        assert_eq!(value("confirmed_store_retained"), 1.0);
        assert_eq!(value("confirmed_store_pruned"), 3.0);
        assert_eq!(value("confirmed_store_rolled_back"), 2.0);
        assert_eq!(value("final_pool_size"), 5.0);
    }

    #[test]
    fn namespace_reduction_counts_observed_paths() {
        let mut trace = RuntimeTrace::new("run-namespace", "test");
        push(
            &mut trace,
            events::CONFIRMED_ARTIFACT,
            None,
            Some(1),
            &[("path", "encrypted")],
        );
        push(
            &mut trace,
            events::CONFIRMED_ARTIFACT,
            None,
            Some(2),
            &[
                ("path", "plaintext-dleq"),
                ("encrypted_pending_removed", "true"),
            ],
        );

        let dimensions = BTreeMap::new();
        let ctx = context("run-namespace", &dimensions, &trace);
        let rows = namespace_metrics(&trace, &ctx).unwrap();
        let value = |metric: &str| rows.iter().find(|row| row.metric == metric).unwrap().value;

        assert_eq!(value("namespace_paths_observed"), 2.0);
        assert_eq!(value("plaintext_confirmed_count"), 1.0);
        assert_eq!(value("encrypted_pending_removed_by_plaintext_count"), 1.0);
        assert_eq!(rows[0].dimensions["metric_family"], "nullifier-conflict");
        // No plaintext_certificate_observed events -> no DLEQ cost rows.
        assert!(!rows.iter().any(|row| row.metric.starts_with("dleq_")));
    }

    #[test]
    fn namespace_reduction_reduces_dleq_certificate_costs() {
        let mut trace = RuntimeTrace::new("run-dleq", "test");
        push(
            &mut trace,
            events::CONFIRMED_ARTIFACT,
            None,
            Some(1),
            &[("path", "plaintext-dleq")],
        );
        push(
            &mut trace,
            events::PLAINTEXT_CERTIFICATE_OBSERVED,
            None,
            Some(1),
            &[
                ("path", "plaintext-dleq"),
                ("dleq_prove_us", "800"),
                ("dleq_verify_us", "400"),
            ],
        );
        push(
            &mut trace,
            events::PLAINTEXT_CERTIFICATE_OBSERVED,
            None,
            Some(2),
            &[
                ("path", "plaintext-dleq"),
                ("dleq_prove_us", "1200"),
                ("dleq_verify_us", "600"),
            ],
        );

        let dimensions = BTreeMap::new();
        let ctx = context("run-dleq", &dimensions, &trace);
        let rows = namespace_metrics(&trace, &ctx).unwrap();
        let value = |metric: &str| rows.iter().find(|row| row.metric == metric).unwrap().value;

        assert_eq!(value("dleq_certificate_count"), 2.0);
        assert_eq!(value("dleq_prove_mean_us"), 1000.0);
        assert_eq!(value("dleq_prove_p50_us"), 800.0);
        assert_eq!(value("dleq_prove_max_us"), 1200.0);
        assert_eq!(value("dleq_verify_mean_us"), 500.0);
        assert_eq!(value("dleq_verify_p50_us"), 400.0);
        assert_eq!(value("dleq_verify_max_us"), 600.0);
    }

    #[test]
    fn bandwidth_reduction_includes_plain_tx_baseline_and_sample_count() {
        let mut trace = RuntimeTrace::new("run-bandwidth", "test");
        for (tx_index, baseline) in [(0_u64, "110"), (1, "114")] {
            push(
                &mut trace,
                events::PREPARED,
                Some(tx_index),
                Some(0),
                &[
                    ("ciphertext_bytes", "180"),
                    ("public_input_bytes", "96"),
                    ("proof_bytes", "131072"),
                    ("envelope_bytes", "131500"),
                    ("baseline_signed_tx_bytes", baseline),
                ],
            );
        }
        push(
            &mut trace,
            events::CANDIDATE_SELECTED,
            Some(0),
            Some(1),
            &[("candidate_wire_bytes", "312")],
        );
        push(
            &mut trace,
            events::CONFIRMED_ARTIFACT,
            Some(0),
            Some(2),
            &[
                ("path", "encrypted"),
                ("confirmed_nullifier_artifact_bytes", "104"),
            ],
        );

        let dimensions = BTreeMap::new();
        let ctx = context("run-bandwidth", &dimensions, &trace);
        let rows = bandwidth_metrics(&trace, &ctx).unwrap();
        let row = |metric: &str| rows.iter().find(|row| row.metric == metric).unwrap();

        assert_eq!(row("baseline_signed_tx_bytes").value, 112.0);
        assert_eq!(row("baseline_signed_tx_bytes").unit, "bytes");
        assert_eq!(row("bandwidth_sample_count").value, 2.0);
        assert_eq!(row("bandwidth_sample_count").unit, "samples");
        assert_eq!(row("envelope_bytes").value, 131500.0);
    }

    #[test]
    fn namespace_reduction_errors_without_slot_consuming_events() {
        let trace = RuntimeTrace::new("run-namespace-empty", "test");
        let dimensions = BTreeMap::new();
        let ctx = context("run-namespace-empty", &dimensions, &trace);

        let error = namespace_metrics(&trace, &ctx).expect_err("no confirmed artifacts must error");

        assert!(
            error.to_string().contains("zero slot-consuming"),
            "unexpected error: {error}"
        );
    }

    fn opening_applied(trace: &mut RuntimeTrace, tx_index: u64, state: &str, adapter: &str) {
        push(
            trace,
            events::OPENING_APPLIED,
            Some(tx_index),
            Some(0),
            &[
                ("state", state),
                ("opening_adapter", adapter),
                ("wall_us", "55.0"),
            ],
        );
    }

    #[test]
    fn opening_reduction_counts_every_lifecycle_state() {
        let mut trace = RuntimeTrace::new("run-opening", "test");
        opening_applied(&mut trace, 0, "opened_valid", "secp256k1-ecies");
        opening_applied(
            &mut trace,
            1,
            "opened_invalid_ciphertext",
            "secp256k1-ecies",
        );
        opening_applied(
            &mut trace,
            2,
            "opened_invalid_payload_commitment",
            "abstract-no-binding",
        );
        push(
            &mut trace,
            events::OPENING_STATE_OBSERVED,
            Some(3),
            Some(0),
            &[("state", "admitted_pre_decryption")],
        );
        push(
            &mut trace,
            events::BLOCK_PROJECTED,
            None,
            Some(9),
            &[
                ("pool_size", "0"),
                ("empty", "true"),
                ("expired_unopened", "1"),
            ],
        );
        push(&mut trace, events::EVICTED, None, Some(9), &[]);

        let dimensions = BTreeMap::new();
        let ctx = context("run-opening", &dimensions, &trace);
        let rows = opening_metrics(&trace, &ctx).unwrap();
        let value = |metric: &str| rows.iter().find(|row| row.metric == metric).unwrap().value;

        assert_eq!(value("opened_valid_count"), 1.0);
        assert_eq!(value("opened_invalid_ciphertext_count"), 1.0);
        assert_eq!(value("opened_invalid_payload_commitment_count"), 1.0);
        assert_eq!(value("expired_unopened_count"), 1.0);
        assert_eq!(value("admitted_pre_decryption_count"), 1.0);
        assert_eq!(value("evicted_count"), 1.0);
        assert_eq!(value("opening_wall_us_sample_count"), 3.0);
        assert_eq!(rows[0].dimensions["metric_family"], "opening-lifecycle");
        assert_eq!(
            rows[0].dimensions["opening_adapter_tiers"],
            "secp256k1-ecies+abstract-no-binding"
        );
    }

    #[test]
    fn opening_reduction_errors_when_an_exercised_state_is_missing() {
        let mut trace = RuntimeTrace::new("run-opening-missing", "test");
        opening_applied(&mut trace, 0, "opened_valid", "secp256k1-ecies");
        opening_applied(
            &mut trace,
            1,
            "opened_invalid_payload_commitment",
            "abstract-no-binding",
        );
        push(
            &mut trace,
            events::BLOCK_PROJECTED,
            None,
            Some(9),
            &[
                ("pool_size", "0"),
                ("empty", "true"),
                ("expired_unopened", "1"),
            ],
        );

        let dimensions = BTreeMap::new();
        let ctx = context("run-opening-missing", &dimensions, &trace);
        let error = opening_metrics(&trace, &ctx).expect_err("missing state must error");

        assert!(
            error.to_string().contains("opened_invalid_ciphertext"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn invalid_reduction_emits_per_code_reject_latency_rows() {
        let mut trace = RuntimeTrace::new("run-invalid", "test");
        push(
            &mut trace,
            events::SUBMITTED,
            Some(0),
            Some(0),
            &[("class", "valid")],
        );
        push(
            &mut trace,
            events::ADMITTED,
            Some(0),
            Some(0),
            &admitted_fields(),
        );
        push(&mut trace, events::INCLUDED, Some(0), Some(1), &[]);
        for (tx_index, code, boundary) in [
            (1, "proof_verification_failed", "proof-verification"),
            (2, "stale_leaf_anchor", "pre-proof"),
        ] {
            push(
                &mut trace,
                events::SUBMITTED,
                Some(tx_index),
                Some(0),
                &[("class", "invalid")],
            );
            push(
                &mut trace,
                events::REJECTED,
                Some(tx_index),
                Some(0),
                &[
                    ("class", "invalid"),
                    ("rejection_class", "invalid-proof"),
                    ("rejection_code", code),
                    ("boundary", boundary),
                    ("wall_us", "33.0"),
                ],
            );
        }
        push(
            &mut trace,
            events::BLOCK_PROJECTED,
            None,
            Some(1),
            &[("pool_size", "0"), ("empty", "false")],
        );

        let mut dimensions = BTreeMap::new();
        dimensions.insert("workload_rejection_class".into(), "invalid-proof".into());
        let ctx = context("run-invalid", &dimensions, &trace);
        let rows = invalid_workload_metrics(&trace, &ctx).unwrap();

        let reject_rows = rows
            .iter()
            .filter(|row| row.metric == "reject_wall_us_p95")
            .collect::<Vec<_>>();
        assert_eq!(reject_rows.len(), 2);
        let codes = reject_rows
            .iter()
            .map(|row| row.dimensions["rejection_code"].as_str())
            .collect::<Vec<_>>();
        assert!(codes.contains(&"proof_verification_failed"));
        assert!(codes.contains(&"stale_leaf_anchor"));
        assert!(
            rows.iter()
                .filter(|row| row.metric == "reject_wall_us_sample_count")
                .all(|row| row.value == 1.0)
        );

        let value = |metric: &str| {
            rows.iter()
                .find(|row| row.metric == metric)
                .unwrap_or_else(|| panic!("missing {metric}"))
                .value
        };
        assert_eq!(value("pre_proof_rejection_count"), 1.0);
        assert_eq!(value("post_proof_rejection_count"), 1.0);
        assert_eq!(value("avoided_verifier_work"), 1.0);
    }
}
