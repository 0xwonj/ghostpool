#!/usr/bin/env python3
"""Render deterministic SVG figures from ghostpool-harness aggregate CSVs.

The renderer intentionally uses only the Python standard library. The harness
owns validation and CSV generation; this script turns already admitted figure
bundles into reviewable SVG artifacts without adding a plotting runtime to the
Rust workspace.
"""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import math
import os
import re
from pathlib import Path
from statistics import mean
from typing import Iterable


COLORS = {
    "ink": "#172026",
    "muted": "#60707a",
    "grid": "#d6dee3",
    "axis": "#8a98a2",
    "green": "#2b8a3e",
    "amber": "#b7791f",
    "red": "#c92a2a",
    "blue": "#1f6feb",
    "teal": "#0f766e",
    "violet": "#6f42c1",
    "orange": "#c05621",
    "surface": "#f8fafc",
}

ARRIVAL_ORDER = {
    "below-capacity": 0,
    "near-capacity": 1,
    "above-capacity": 2,
}

FIGURE_NOTES = {
    "suite_coverage": {
        "latex_label": "fig:suite-coverage",
        "caption": (
            "Suite admission status for the GhostPool evaluation harness. Green "
            "experiments are validation-passing and paper-usable under strict "
            "suite admission; red entries identify missing evidence."
        ),
        "claim": "Shows which E1-E10 claims are admitted by the inspected aggregate.",
        "scope": "Final only when all ten experiments are present; diagnostic otherwise.",
    },
    "e2_prover_latency_cdf": {
        "latex_label": "fig:e2-prover-latency",
        "caption": (
            "Distribution of real SP1 compressed proof-generation latency for the "
            "leaf proof used by GhostPool admission."
        ),
        "claim": "Prover micro-cost for the implemented SP1 path.",
        "scope": "Microbenchmark evidence; not a 100k-proof throughput claim.",
    },
    "e3_verifier_latency": {
        "latex_label": "fig:e3-verifier-latency",
        "caption": (
            "Real SP1 compressed verifier latency percentiles across the configured "
            "concurrency sweep."
        ),
        "claim": "Verifier micro-cost and tail latency.",
        "scope": "Proof-corpus replay over the recorded unique-proof corpus.",
    },
    "e3_verifier_throughput": {
        "latex_label": "fig:e3-verifier-throughput",
        "caption": (
            "Estimated verifier service capacity from real SP1 compressed verifier "
            "latency at each concurrency level."
        ),
        "claim": "Calibrated verifier-capacity inputs used by E5.",
        "scope": "Capacity estimate from verifier micro-costs; not live txpool throughput.",
    },
    "e4_e5_mempool_scale_prepared": {
        "latex_label": "fig:mempool-scale",
        "caption": (
            "Prepared transaction counts for local fixture scale and calibrated "
            "modeled-queue scale at near-capacity load."
        ),
        "claim": "Local scale behavior under the shared E4/E5 workload axes.",
        "scope": "Local synthetic scale evidence, separated from live Reth E10 claims.",
    },
    "e5_modeled_queue_depth": {
        "latex_label": "fig:e5-queue-depth",
        "caption": (
            "Modeled verifier queue depth under calibrated SP1 verifier service "
            "times across pool sizes and worker counts."
        ),
        "claim": "Verifier bottleneck and worker scaling.",
        "scope": "Modeled queue evidence calibrated by real verifier measurements.",
    },
    "e7_rejection_coverage": {
        "latex_label": "fig:e7-rejections",
        "caption": (
            "Coverage of adversarial rejection classes exercised by the local "
            "negative-control workloads."
        ),
        "claim": "Invalid openings, malformed ciphertexts, duplicate nullifiers, stale anchors, and fee/proof failures are rejected.",
        "scope": "Local adversarial workload coverage, not live adversarial traffic.",
    },
    "e8_retention_namespace": {
        "latex_label": "fig:e8-shared-namespace",
        "caption": (
            "Retention/reorg coverage plus the mixed plaintext-DLEQ/encrypted "
            "candidate row demonstrating a shared nullifier namespace."
        ),
        "claim": "Shared plaintext/encrypted nullifier-namespace contribution.",
        "scope": "Local artifact-stream evidence; live extraction remains gated by E10.",
    },
    "e9_envelope_size_breakdown": {
        "latex_label": "fig:e9-envelope-size",
        "caption": (
            "Per-transaction artifact-size breakdown for signed transaction, "
            "ciphertext, proof, and observed payload components."
        ),
        "claim": "Bandwidth and artifact overhead.",
        "scope": "Serialized artifact sizes only; network propagation overhead is excluded.",
    },
    "latency_p95_by_stage": {
        "latex_label": "fig:stage-latency-p95",
        "caption": "P95 latency by scenario and stage over admitted latency-summary rows.",
        "claim": "Stage-level latency attribution in the harness.",
        "scope": "Harness-local timing unless the row carries live Reth evidence.",
    },
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render SVG figures from a ghostpool-harness aggregate directory."
    )
    parser.add_argument(
        "aggregate_dir",
        type=Path,
        help="Aggregate directory containing paper-package.json and figures/*.csv.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory. Defaults to <aggregate_dir>/paper-figures.",
    )
    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="Render diagnostic figures from an incomplete suite package.",
    )
    return parser.parse_args()


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def read_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def require_complete_package(package: dict, package_path: Path, allow_incomplete: bool) -> None:
    validation_summary = package.get("validation_summary") or {}
    suite_summary = package.get("suite_summary") or {}
    admission_mode = suite_summary.get("admission_mode") == "strict"
    validation_passed = validation_summary.get("all_validation_passed") is True
    paper_usable = validation_summary.get("all_paper_usable") is True
    required_count = suite_summary.get("required_experiment_count") == 10
    paper_usable_count = suite_summary.get("paper_usable_experiment_count") == 10
    required_present = suite_summary.get("all_required_present") is True
    required_paper = suite_summary.get("all_required_paper_usable") is True
    if (
        admission_mode
        and validation_passed
        and paper_usable
        and required_count
        and paper_usable_count
        and required_present
        and required_paper
    ):
        return
    if allow_incomplete:
        return
    raise SystemExit(
        "paper figures require a complete strict suite package; "
        f"{package_path} is incomplete "
        f"(admission_mode={suite_summary.get('admission_mode')}, "
        f"validation={validation_passed}, paper={paper_usable}, "
        f"required_experiment_count={suite_summary.get('required_experiment_count')}, "
        f"paper_usable_experiment_count={suite_summary.get('paper_usable_experiment_count')}, "
        f"all_required_present={required_present}, "
        f"all_required_paper_usable={required_paper}). "
        "Use --allow-incomplete only for diagnostic smoke figures."
    )


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def as_float(value: str | None, default: float = 0.0) -> float:
    if value is None or value == "":
        return default
    try:
        parsed = float(value)
    except ValueError:
        return default
    if not math.isfinite(parsed):
        return default
    return parsed


def as_int(value: str | None, default: int = 0) -> int:
    return int(as_float(value, float(default)))


def percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * quantile
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return ordered[lower]
    weight = rank - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def paper_rows(rows: Iterable[dict[str, str]]) -> list[dict[str, str]]:
    return [
        row
        for row in rows
        if row.get("paper_usable") == "true"
        and row.get("validation_status") == "pass"
        and row.get("artifact_status") == "pass"
    ]


def suite_experiment(package: dict, experiment_id: str) -> dict:
    experiments = package.get("suite_summary", {}).get("experiments", [])
    return next((item for item in experiments if item.get("experiment") == experiment_id), {})


def suite_input_root(package: dict, aggregate_dir: Path) -> Path:
    raw = package.get("input_root") or ""
    candidates: list[Path] = []
    if raw:
        raw_path = Path(raw)
        if raw_path.is_absolute():
            candidates.append(raw_path)
        else:
            candidates.extend(
                [
                    Path.cwd() / raw_path,
                    aggregate_dir / raw_path,
                    aggregate_dir.parent / raw_path,
                ]
            )
    candidates.append(aggregate_dir.parent)
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.exists():
            return resolved
    return aggregate_dir.parent.resolve()


def admitted_run_ids(package: dict, experiment_id: str) -> list[str]:
    experiment = suite_experiment(package, experiment_id)
    if experiment.get("status") != "present-paper-usable":
        return []
    return [str(run_id) for run_id in experiment.get("observed_run_ids") or []]


def read_calibration(input_root: Path, run_id: str, file_name: str) -> dict | None:
    path = input_root / "runs" / run_id / "calibration" / file_name
    if not path.exists():
        return None
    return read_json(path)


def extract_matrix_point(run_id: str) -> tuple[int | None, int | None, str | None]:
    pool_match = re.search(r"pool-(\d+)", run_id)
    workers_match = re.search(r"workers-(\d+)", run_id)
    arrival_match = re.search(
        r"arrival-(below-capacity|near-capacity|above-capacity)", run_id
    )
    pool = int(pool_match.group(1)) if pool_match else None
    workers = int(workers_match.group(1)) if workers_match else None
    arrival = arrival_match.group(1) if arrival_match else None
    return pool, workers, arrival


def track_label(row: dict[str, str]) -> str:
    model = row.get("calibration_model") or ""
    verifier = row.get("verifier_mode") or ""
    if model == "modeled-queue":
        return "E5 modeled queue"
    if model == "proof-corpus-replay":
        return "E5 proof-corpus replay"
    if verifier == "fixture":
        return "E4 fixture"
    return model or verifier or row.get("scenario") or "unknown"


def text(
    x: float,
    y: float,
    value: object,
    size: int = 14,
    color: str = COLORS["ink"],
    anchor: str = "start",
    weight: str = "400",
) -> str:
    return (
        f'<text x="{x:.2f}" y="{y:.2f}" font-size="{size}" '
        f'fill="{color}" text-anchor="{anchor}" font-weight="{weight}">'
        f"{esc(value)}</text>"
    )


def wrap_words(value: object, max_chars: int) -> list[str]:
    raw = str(value).strip()
    if not raw:
        return [""]
    if max_chars <= 0:
        return [raw]

    lines: list[str] = []
    current = ""
    for word in raw.split():
        while len(word) > max_chars:
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:max_chars])
            word = word[max_chars:]
        candidate = word if not current else f"{current} {word}"
        if len(candidate) <= max_chars:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def wrapped_text(
    x: float,
    y: float,
    value: object,
    max_chars: int,
    size: int = 14,
    color: str = COLORS["ink"],
    anchor: str = "start",
    weight: str = "400",
    line_height: float | None = None,
) -> list[str]:
    spacing = float(line_height if line_height is not None else size + 4)
    return [
        text(x, y + index * spacing, line, size, color, anchor, weight)
        for index, line in enumerate(wrap_words(value, max_chars))
    ]


def svg_doc(width: int, height: int, body: list[str]) -> str:
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img">',
            "<style>",
            "text { font-family: Inter, Arial, sans-serif; }",
            ".mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }",
            "</style>",
            *body,
            "</svg>",
            "",
        ]
    )


def write_text_atomic(path: Path, content: str) -> None:
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def write_svg(path: Path, width: int, height: int, body: list[str]) -> None:
    write_text_atomic(path, svg_doc(width, height, body))


def enrich_output(output: dict) -> dict:
    enriched = dict(output)
    notes = FIGURE_NOTES.get(str(output.get("kind") or ""), {})
    for key, value in notes.items():
        enriched.setdefault(key, value)
    return enriched


def write_figure_index(out_dir: Path, manifest: dict) -> None:
    outputs = [enrich_output(output) for output in manifest.get("outputs") or []]
    suite = manifest.get("suite_summary") or {}
    aggregate_dir = manifest.get("aggregate_dir") or ""
    paper_package = manifest.get("paper_package") or ""
    allow_incomplete = manifest.get("allow_incomplete") is True

    lines = [
        "# GhostPool Paper Figure Index",
        "",
        f"Aggregate: `{aggregate_dir}`",
        f"Paper package: `{paper_package}`",
        f"Admission mode: `{suite.get('admission_mode', 'unknown')}`",
        (
            "Suite coverage: "
            f"`{suite.get('paper_usable_experiment_count', 'unknown')}/"
            f"{suite.get('required_experiment_count', 'unknown')}` paper-usable experiments"
        ),
        f"Diagnostic incomplete render: `{str(allow_incomplete).lower()}`",
        "",
    ]
    if allow_incomplete:
        lines.extend(
            [
                "This index was rendered with `--allow-incomplete`. Use it for figure drafting and review, not as final admitted paper evidence.",
                "",
            ]
        )

    for index, output in enumerate(outputs, start=1):
        path = Path(str(output.get("path") or ""))
        display_path = path.name if path.name else str(path)
        lines.extend(
            [
                f"## Figure {index}. {output.get('title', output.get('kind', 'Untitled'))}",
                "",
                f"- File: `{display_path}`",
                f"- Kind: `{output.get('kind', 'unknown')}`",
                f"- LaTeX label: `{output.get('latex_label', '')}`",
                f"- Caption: {output.get('caption', '')}",
                f"- Claim: {output.get('claim', '')}",
                f"- Scope: {output.get('scope', '')}",
                "",
            ]
        )
    write_text_atomic(out_dir / "figure-index.md", "\n".join(lines))

    csv_buffer = io.StringIO()
    writer = csv.DictWriter(
        csv_buffer,
        fieldnames=[
            "index",
            "kind",
            "title",
            "file",
            "latex_label",
            "caption",
            "claim",
            "scope",
        ],
    )
    writer.writeheader()
    for index, output in enumerate(outputs, start=1):
        path = Path(str(output.get("path") or ""))
        writer.writerow(
            {
                "index": index,
                "kind": output.get("kind", ""),
                "title": output.get("title", ""),
                "file": path.name if path.name else str(path),
                "latex_label": output.get("latex_label", ""),
                "caption": output.get("caption", ""),
                "claim": output.get("claim", ""),
                "scope": output.get("scope", ""),
            }
        )
    write_text_atomic(out_dir / "figure-index.csv", csv_buffer.getvalue())


def nice_ticks(max_value: float, count: int = 5) -> list[float]:
    if max_value <= 0:
        return [0.0]
    raw_step = max_value / max(count - 1, 1)
    magnitude = 10 ** math.floor(math.log10(raw_step))
    scaled = raw_step / magnitude
    if scaled <= 1:
        step = magnitude
    elif scaled <= 2:
        step = 2 * magnitude
    elif scaled <= 5:
        step = 5 * magnitude
    else:
        step = 10 * magnitude
    upper = math.ceil(max_value / step) * step
    ticks = []
    value = 0.0
    while value <= upper + step * 0.1:
        ticks.append(value)
        value += step
    return ticks


def fmt_value(value: float) -> str:
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if value >= 1_000:
        return f"{value / 1_000:.0f}k"
    if value >= 10:
        return f"{value:.0f}"
    return f"{value:.2g}"


def grouped_bar_chart(
    path: Path,
    title: str,
    subtitle: str,
    labels: list[str],
    series: list[tuple[str, list[float], str]],
    y_label: str,
    note: str,
) -> dict:
    width = 1120
    rotated_labels = len(labels) > 6 or any(len(label) > 14 for label in labels)
    height = 760 if rotated_labels else 680
    left = 92
    right = 32
    top = 96
    bottom = 190 if rotated_labels else 112
    plot_w = width - left - right
    plot_h = height - top - bottom
    max_value = max((value for _, values, _ in series for value in values), default=0.0)
    ticks = nice_ticks(max_value)
    y_max = max(ticks) if ticks else 1.0
    group_w = plot_w / max(len(labels), 1)
    bar_gap = 4
    bar_w = max(5, (group_w * 0.72 - bar_gap * max(len(series) - 1, 0)) / max(len(series), 1))

    body = [
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="white"/>',
        text(32, 44, title, 24, weight="700"),
        *wrapped_text(32, 70, subtitle, 132, 13, COLORS["muted"], line_height=16),
        text(28, top + plot_h / 2, y_label, 13, COLORS["muted"]),
    ]
    for tick in ticks:
        y = top + plot_h - (tick / y_max) * plot_h if y_max else top + plot_h
        body.append(
            f'<line x1="{left}" y1="{y:.2f}" x2="{width - right}" y2="{y:.2f}" '
            f'stroke="{COLORS["grid"]}" stroke-width="1"/>'
        )
        body.append(text(left - 10, y + 4, fmt_value(tick), 12, COLORS["muted"], "end"))
    body.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}" '
        f'stroke="{COLORS["axis"]}" stroke-width="1.2"/>'
    )

    for group_index, label in enumerate(labels):
        x0 = left + group_index * group_w + group_w * 0.14
        for series_index, (_name, values, color) in enumerate(series):
            value = values[group_index] if group_index < len(values) else 0.0
            bar_h = (value / y_max) * plot_h if y_max else 0.0
            x = x0 + series_index * (bar_w + bar_gap)
            y = top + plot_h - bar_h
            body.append(
                f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar_w:.2f}" height="{bar_h:.2f}" '
                f'fill="{color}"/>'
            )
        label_x = left + group_index * group_w + group_w / 2
        label_y = top + plot_h + 30
        if rotated_labels:
            body.append(
                f'<text x="{label_x:.2f}" y="{label_y:.2f}" font-size="11" '
                f'fill="{COLORS["ink"]}" text-anchor="end" '
                f'transform="rotate(-34 {label_x:.2f} {label_y:.2f})">{esc(label)}</text>'
            )
        else:
            body.append(text(label_x, label_y, label, 12, COLORS["ink"], "middle"))

    legend_x = left
    legend_y = height - 58
    for name, _values, color in series:
        body.append(f'<rect x="{legend_x}" y="{legend_y - 11}" width="14" height="14" fill="{color}"/>')
        body.append(text(legend_x + 20, legend_y, name, 13, COLORS["ink"]))
        legend_x += max(160, len(name) * 8 + 38)
    body.extend(wrapped_text(left, height - 34, note, 132, 12, COLORS["muted"], line_height=15))
    write_svg(path, width, height, body)
    return {"path": str(path), "kind": "grouped_bar", "title": title}


def cdf_chart(
    path: Path,
    title: str,
    subtitle: str,
    values: list[float],
    x_label: str,
    note: str,
    color: str,
) -> dict | None:
    if not values:
        return None
    ordered = sorted(values)
    width = 1120
    height = 660
    left = 92
    right = 44
    top = 96
    bottom = 112
    plot_w = width - left - right
    plot_h = height - top - bottom
    x_min = min(ordered)
    x_max = max(ordered)
    if x_min == x_max:
        x_min = 0.0
    padding = (x_max - x_min) * 0.04 if x_max > x_min else max(x_max * 0.04, 1.0)
    x_min = max(0.0, x_min - padding)
    x_max = x_max + padding
    ticks = nice_ticks(x_max - x_min)
    x_ticks = [x_min + tick for tick in ticks]
    y_ticks = [0, 25, 50, 75, 100]

    def x_pos(value: float) -> float:
        return left + ((value - x_min) / max(x_max - x_min, 1.0)) * plot_w

    def y_pos(percent: float) -> float:
        return top + plot_h - (percent / 100.0) * plot_h

    points = []
    for index, value in enumerate(ordered):
        percent = ((index + 1) / len(ordered)) * 100.0
        points.append(f"{x_pos(value):.2f},{y_pos(percent):.2f}")

    body = [
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="white"/>',
        text(32, 44, title, 24, weight="700"),
        *wrapped_text(32, 70, subtitle, 132, 13, COLORS["muted"], line_height=16),
        text(28, top + plot_h / 2, "cumulative %", 13, COLORS["muted"]),
        text(left + plot_w / 2, height - 42, x_label, 13, COLORS["muted"], "middle"),
    ]
    for tick in y_ticks:
        y = y_pos(tick)
        body.append(
            f'<line x1="{left}" y1="{y:.2f}" x2="{width - right}" y2="{y:.2f}" '
            f'stroke="{COLORS["grid"]}" stroke-width="1"/>'
        )
        body.append(text(left - 10, y + 4, f"{tick}%", 12, COLORS["muted"], "end"))
    for tick in x_ticks:
        x = x_pos(tick)
        body.append(
            f'<line x1="{x:.2f}" y1="{top}" x2="{x:.2f}" y2="{top + plot_h}" '
            f'stroke="{COLORS["grid"]}" stroke-width="1"/>'
        )
        body.append(text(x, top + plot_h + 26, fmt_value(tick), 12, COLORS["muted"], "middle"))
    body.append(
        f'<polyline points="{" ".join(points)}" fill="none" stroke="{color}" '
        f'stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/>'
    )
    body.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}" '
        f'stroke="{COLORS["axis"]}" stroke-width="1.2"/>'
    )
    p50 = percentile(ordered, 0.50)
    p95 = percentile(ordered, 0.95)
    p99 = percentile(ordered, 0.99)
    body.append(text(left, height - 78, f"n={len(ordered)}  p50={fmt_value(p50)}  p95={fmt_value(p95)}  p99={fmt_value(p99)}", 12, COLORS["ink"], weight="700"))
    body.extend(wrapped_text(left, height - 34, note, 136, 12, COLORS["muted"], line_height=15))
    write_svg(path, width, height, body)
    return {"path": str(path), "kind": "cdf", "title": title}


def suite_coverage(path: Path, package: dict) -> dict:
    experiments = package.get("suite_summary", {}).get("experiments", [])
    width = 1120
    height = 440
    left = 44
    top = 104
    cell_w = 98
    cell_h = 94
    body = [
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="white"/>',
        text(32, 44, "Suite Coverage Admission", 24, weight="700"),
        *wrapped_text(
            32,
            70,
            f"mode={package.get('suite_summary', {}).get('admission_mode', 'unknown')} "
            f"paper_usable={package.get('suite_summary', {}).get('paper_usable_experiment_count', 0)}/"
            f"{package.get('suite_summary', {}).get('required_experiment_count', 0)}",
            132,
            13,
            COLORS["muted"],
            line_height=16,
        ),
    ]
    for index, experiment in enumerate(experiments):
        x = left + index * cell_w
        status = experiment.get("status", "missing")
        color = COLORS["green"] if status == "present-paper-usable" else COLORS["amber"]
        if status == "missing" or status == "present-not-paper-usable":
            color = COLORS["red"]
        body.append(
            f'<rect x="{x}" y="{top}" width="{cell_w - 10}" height="{cell_h}" rx="6" '
            f'fill="{color}" opacity="0.92"/>'
        )
        body.append(text(x + (cell_w - 10) / 2, top + 38, experiment.get("experiment", "?"), 24, "white", "middle", "700"))
        body.append(text(x + (cell_w - 10) / 2, top + 66, status.replace("present-", ""), 10, "white", "middle"))
    e10 = next((item for item in experiments if item.get("experiment") == "E10"), None)
    if e10 and e10.get("blocker"):
        body.append(text(44, 250, "Current blocker", 15, COLORS["ink"], weight="700"))
        body.extend(wrapped_text(44, 276, e10["blocker"], 126, 13, COLORS["muted"], line_height=16))
    body.extend(
        wrapped_text(
            44,
            388,
            "Green cells are validation-passing and paper-usable under the selected suite admission mode.",
            132,
            12,
            COLORS["muted"],
            line_height=15,
        )
    )
    write_svg(path, width, height, body)
    return {"path": str(path), "kind": "suite_coverage", "title": "Suite Coverage Admission"}


def e8_retention_namespace(path: Path, package: dict) -> dict | None:
    experiments = package.get("suite_summary", {}).get("experiments", [])
    e8 = next((item for item in experiments if item.get("experiment") == "E8"), None)
    if not e8:
        return None
    requirements = e8.get("coverage_requirements") or []
    matrix_req = next(
        (
            req
            for req in requirements
            if "batch x horizon x depth matrix" in req.get("requirement", "")
        ),
        {},
    )
    namespace_req = next(
        (
            req
            for req in requirements
            if "plaintext-DLEQ/encrypted namespace" in req.get("requirement", "")
        ),
        {},
    )
    observed_matrix = set(matrix_req.get("observed_values") or [])
    observed_namespace = set(namespace_req.get("observed_values") or [])
    if not observed_matrix and not observed_namespace:
        return None

    batches = [1, 100, 1000]
    columns = [(64, 1), (64, 2), (64, 8), (256, 1), (256, 2), (256, 8)]
    width = 1120
    height = 620
    left = 118
    top = 146
    cell_w = 98
    cell_h = 72
    matrix_w = cell_w * len(columns)
    body = [
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="white"/>',
        text(32, 44, "E8 Retention And Shared Namespace Evidence", 24, weight="700"),
        text(
            32,
            70,
            "Strict-suite retention coverage plus the mixed plaintext-DLEQ/encrypted nullifier row.",
            13,
            COLORS["muted"],
        ),
        text(left, 118, "Retention/reorg matrix", 15, COLORS["ink"], weight="700"),
    ]
    for col, (horizon, depth) in enumerate(columns):
        x = left + col * cell_w + cell_w / 2
        body.append(text(x, top - 22, f"H{horizon}", 12, COLORS["ink"], "middle", "700"))
        body.append(text(x, top - 6, f"D{depth}", 11, COLORS["muted"], "middle"))
    for row_idx, batch in enumerate(batches):
        y = top + row_idx * cell_h
        body.append(text(left - 16, y + cell_h / 2 + 4, f"B{batch}", 13, COLORS["ink"], "end", "700"))
        for col, (horizon, depth) in enumerate(columns):
            x = left + col * cell_w
            key = f"batch={batch},horizon={horizon},depth={depth}"
            present = key in observed_matrix
            color = COLORS["green"] if present else COLORS["red"]
            label = "pass" if present else "miss"
            body.append(
                f'<rect x="{x}" y="{y}" width="{cell_w - 8}" height="{cell_h - 8}" '
                f'rx="4" fill="{color}" opacity="0.9"/>'
            )
            body.append(text(x + (cell_w - 8) / 2, y + cell_h / 2 + 4, label, 13, "white", "middle", "700"))

    namespace_x = left + matrix_w + 54
    namespace_y = top
    namespace_pass = "plaintext-dleq-confirms-encrypted-candidate" in observed_namespace
    namespace_color = COLORS["green"] if namespace_pass else COLORS["red"]
    body.extend(
        [
            text(namespace_x, 118, "Mixed namespace row", 15, COLORS["ink"], weight="700"),
            f'<rect x="{namespace_x}" y="{namespace_y}" width="286" height="208" rx="6" '
            f'fill="{COLORS["surface"]}" stroke="{namespace_color}" stroke-width="2"/>',
            f'<circle cx="{namespace_x + 44}" cy="{namespace_y + 54}" r="16" fill="{COLORS["blue"]}"/>',
            text(namespace_x + 76, namespace_y + 60, "encrypted candidate", 13, COLORS["ink"], weight="700"),
            f'<line x1="{namespace_x + 44}" y1="{namespace_y + 80}" x2="{namespace_x + 44}" '
            f'y2="{namespace_y + 122}" stroke="{COLORS["axis"]}" stroke-width="2"/>',
            f'<circle cx="{namespace_x + 44}" cy="{namespace_y + 148}" r="16" fill="{COLORS["teal"]}"/>',
            text(namespace_x + 76, namespace_y + 142, "plaintext-DLEQ", 13, COLORS["ink"], weight="700"),
            text(namespace_x + 76, namespace_y + 162, "confirmation", 13, COLORS["ink"], weight="700"),
            text(namespace_x + 24, namespace_y + 198, "same nullifier index", 12, COLORS["muted"]),
        ]
    )
    badge = "observed" if namespace_pass else "missing"
    body.append(
        f'<rect x="{namespace_x}" y="{namespace_y + 236}" width="154" height="34" rx="4" '
        f'fill="{namespace_color}" opacity="0.92"/>'
    )
    body.append(text(namespace_x + 77, namespace_y + 258, badge, 14, "white", "middle", "700"))

    body.extend(
        [
            text(left, 424, f"E8 status: {e8.get('status', 'unknown')}", 13, COLORS["ink"], weight="700"),
            text(
                left,
                448,
                f"paper-usable E8 runs: {e8.get('paper_usable_run_count', 0)}",
                13,
                COLORS["muted"],
            ),
            text(
                left,
                480,
                "Claim boundary: this is local artifact-stream evidence for a shared nullifier namespace.",
                12,
                COLORS["muted"],
            ),
            text(
                left,
                500,
                "Live Reth extraction and operator submission remain gated by E10.",
                12,
                COLORS["muted"],
            ),
        ]
    )
    write_svg(path, width, height, body)
    return {
        "path": str(path),
        "kind": "e8_retention_namespace",
        "title": "E8 Retention And Shared Namespace Evidence",
    }


def e2_prover_latency_cdf(path: Path, package: dict, input_root: Path) -> dict | None:
    latencies_s: list[float] = []
    proof_sizes: list[float] = []
    backends = set()
    for run_id in admitted_run_ids(package, "E2"):
        calibration = read_calibration(input_root, run_id, "proof-calibration.json")
        if not calibration or calibration.get("kind") != "prover":
            continue
        backends.add(str(calibration.get("backend") or "unknown"))
        latencies_s.extend(value / 1_000_000_000.0 for value in calibration.get("latency_ns") or [])
        proof_sizes.extend(float(value) for value in calibration.get("size_bytes") or [])
    if not latencies_s:
        return None
    proof_size = percentile(proof_sizes, 0.50) if proof_sizes else 0.0
    backend_label = ",".join(sorted(backends)) or "unknown"
    rendered = cdf_chart(
        path,
        "E2 Proof Generation Latency CDF",
        f"backend={backend_label}; median proof size={fmt_value(proof_size)} bytes.",
        latencies_s,
        "seconds",
        "Scope: real SP1 compressed prover micro-cost evidence; not a 100k-proof throughput claim.",
        COLORS["blue"],
    )
    if rendered is not None:
        rendered["kind"] = "e2_prover_latency_cdf"
    return rendered


def e3_verifier_latency(path: Path, package: dict, input_root: Path) -> dict | None:
    rows: dict[int, dict[str, float]] = {}
    for run_id in admitted_run_ids(package, "E3"):
        calibration = read_calibration(input_root, run_id, "verifier-calibration.json")
        if not calibration or calibration.get("kind") != "verifier":
            continue
        concurrency = int(calibration.get("concurrency") or 1)
        latencies_ms = [
            value / 1_000_000.0 for value in calibration.get("latency_ns") or []
        ]
        if not latencies_ms:
            continue
        rows[concurrency] = {
            "p50": percentile(latencies_ms, 0.50),
            "p95": percentile(latencies_ms, 0.95),
            "p99": percentile(latencies_ms, 0.99),
            "samples": float(len(latencies_ms)),
            "unique_proofs": float(
                calibration.get("unique_proof_count") or len(latencies_ms)
            ),
            "replay": 1.0
            if calibration.get("evidence_kind") == "proof-corpus-replay"
            else 0.0,
        }
    if not rows:
        return None
    concurrencies = sorted(rows)
    total_samples = int(sum(rows[concurrency]["samples"] for concurrency in concurrencies))
    min_unique = int(min(rows[concurrency]["unique_proofs"] for concurrency in concurrencies))
    replayed = any(rows[concurrency]["replay"] for concurrency in concurrencies)
    subtitle = (
        f"Real SP1 compressed verifier invocations, n={total_samples}; "
        f"replayed corpus has at least {min_unique} unique proofs."
        if replayed
        else f"Real SP1 compressed verifier samples, n={total_samples}; latency percentiles are per proof."
    )
    rendered = grouped_bar_chart(
        path,
        "E3 Verification Latency By Concurrency",
        subtitle,
        [str(concurrency) for concurrency in concurrencies],
        [
            ("p50", [rows[concurrency]["p50"] for concurrency in concurrencies], COLORS["teal"]),
            ("p95", [rows[concurrency]["p95"] for concurrency in concurrencies], COLORS["violet"]),
            ("p99", [rows[concurrency]["p99"] for concurrency in concurrencies], COLORS["orange"]),
        ],
        "milliseconds",
        "Scope: verifier micro-cost distribution; system queueing appears in E5.",
    )
    rendered["kind"] = "e3_verifier_latency"
    return rendered


def e3_verifier_throughput(path: Path, package: dict, input_root: Path) -> dict | None:
    throughput: dict[int, float] = {}
    unique_by_concurrency: dict[int, int] = {}
    for run_id in admitted_run_ids(package, "E3"):
        calibration = read_calibration(input_root, run_id, "verifier-calibration.json")
        if not calibration or calibration.get("kind") != "verifier":
            continue
        concurrency = int(calibration.get("concurrency") or 1)
        latencies_s = [
            value / 1_000_000_000.0 for value in calibration.get("latency_ns") or []
        ]
        if not latencies_s:
            continue
        throughput[concurrency] = concurrency / mean(latencies_s)
        if calibration.get("evidence_kind") == "proof-corpus-replay":
            unique_by_concurrency[concurrency] = int(
                calibration.get("unique_proof_count") or len(latencies_s)
            )
    if not throughput:
        return None
    concurrencies = sorted(throughput)
    replayed = bool(unique_by_concurrency)
    min_unique = min(unique_by_concurrency.values()) if replayed else 0
    rendered = grouped_bar_chart(
        path,
        "E3 Verification Throughput Vs Concurrency",
        (
            f"Throughput is concurrency divided by mean real verifier latency; replay corpus >= {min_unique} unique proofs."
            if replayed
            else "Throughput is concurrency divided by mean real verifier latency."
        ),
        [str(concurrency) for concurrency in concurrencies],
        [
            (
                "SP1 compressed verifier",
                [throughput[concurrency] for concurrency in concurrencies],
                COLORS["green"],
            )
        ],
        "proofs / second",
        "Scope: verifier micro-cost capacity estimate; not live txpool throughput.",
    )
    rendered["kind"] = "e3_verifier_throughput"
    return rendered


def e9_envelope_size_breakdown(path: Path, rows: list[dict[str, str]]) -> dict | None:
    resources: dict[str, float] = {}
    prepared_count = 0.0
    for row in paper_rows(rows):
        if row.get("scenario") != "envelope-size-analysis":
            continue
        name = row.get("name") or ""
        value = as_float(row.get("value"))
        resources[name] = max(resources.get(name, 0.0), value)
    if not resources:
        return None
    observed_total = resources.get("observed_payload_bytes_total", 0.0)
    observed_mean = resources.get("observed_payload_bytes_mean", 0.0)
    if observed_total > 0 and observed_mean > 0:
        prepared_count = observed_total / observed_mean
    sample_count = prepared_count or 1.0
    labels = ["signed tx", "ciphertext", "proof", "observed payload"]
    metric_names = [
        "prepared_signed_tx_bytes_total",
        "prepared_ciphertext_bytes_total",
        "proof_bytes_total",
        "observed_payload_bytes_total",
    ]
    values = [resources.get(name, 0.0) / sample_count for name in metric_names]
    if not any(values):
        return None
    rendered = grouped_bar_chart(
        path,
        "E9 Per-Transaction Artifact Size",
        f"Envelope-size analysis normalized over approximately {fmt_value(sample_count)} samples.",
        labels,
        [("bytes/tx", values, COLORS["amber"])],
        "bytes",
        "Scope: local artifact-size overhead; network propagation overhead is excluded.",
    )
    rendered["kind"] = "e9_envelope_size_breakdown"
    return rendered


def mempool_scale_counts(path: Path, rows: list[dict[str, str]]) -> dict | None:
    selected: dict[tuple[str, int], float] = {}
    for row in paper_rows(rows):
        if row.get("scenario") != "mempool-scale" or row.get("name") != "prepared":
            continue
        pool, workers, arrival = extract_matrix_point(row.get("run_id", ""))
        if pool is None or workers is None or arrival != "near-capacity":
            continue
        label = track_label(row)
        if label == "E5 proof-corpus replay":
            continue
        if workers != 1:
            continue
        selected[(label, pool)] = max(selected.get((label, pool), 0.0), as_float(row.get("value")))
    pools = sorted({pool for _label, pool in selected})
    if not pools:
        return None
    labels = [fmt_value(pool) for pool in pools]
    series = []
    for label, color in [("E4 fixture", COLORS["blue"]), ("E5 modeled queue", COLORS["teal"])]:
        series.append((label, [selected.get((label, pool), 0.0) for pool in pools], color))
    rendered = grouped_bar_chart(
        path,
        "Mempool Scale Prepared Transactions",
        "Near-capacity rows, one verifier worker; values come from validation-passing aggregate count bundles.",
        labels,
        series,
        "transactions",
        "Scope: local synthetic scale evidence, not live Reth txpool throughput.",
    )
    rendered["kind"] = "e4_e5_mempool_scale_prepared"
    return rendered


def e5_queue_heatmap(path: Path, rows: list[dict[str, str]]) -> dict | None:
    cells: dict[tuple[int, int], float] = {}
    pools = set()
    workers_set = set()
    for row in paper_rows(rows):
        if row.get("calibration_model") != "modeled-queue":
            continue
        pool, workers, arrival = extract_matrix_point(row.get("run_id", ""))
        if pool is None or workers is None or arrival != "near-capacity":
            continue
        value = as_float(row.get("verifier_queue_depth_max"))
        cells[(pool, workers)] = max(cells.get((pool, workers), 0.0), value)
        pools.add(pool)
        workers_set.add(workers)
    if not cells:
        return None
    pools_ordered = sorted(pools)
    workers_ordered = sorted(workers_set)
    max_value = max(cells.values(), default=1.0)
    width = 940
    height = 560
    left = 160
    top = 112
    cell_w = 118
    cell_h = 88
    body = [
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="white"/>',
        text(32, 44, "E5 Modeled Verifier Queue Depth", 24, weight="700"),
        text(32, 70, "Near-capacity modeled-queue rows; cell value is max verifier queue depth.", 13, COLORS["muted"]),
    ]
    for col, workers in enumerate(workers_ordered):
        body.append(text(left + col * cell_w + cell_w / 2, top - 20, f"{workers} worker", 13, COLORS["ink"], "middle", "700"))
    for row_idx, pool in enumerate(pools_ordered):
        y = top + row_idx * cell_h
        body.append(text(left - 18, y + cell_h / 2 + 4, f"pool {fmt_value(pool)}", 13, COLORS["ink"], "end", "700"))
        for col, workers in enumerate(workers_ordered):
            x = left + col * cell_w
            value = cells.get((pool, workers), 0.0)
            intensity = 0.12 + 0.78 * (value / max_value if max_value else 0.0)
            body.append(
                f'<rect x="{x}" y="{y}" width="{cell_w - 8}" height="{cell_h - 8}" rx="4" '
                f'fill="{COLORS["teal"]}" opacity="{intensity:.3f}"/>'
            )
            body.append(text(x + (cell_w - 8) / 2, y + cell_h / 2 + 4, fmt_value(value), 15, COLORS["ink"], "middle", "700"))
    body.append(text(left, height - 40, "Darker cells indicate higher modeled verifier backlog under calibrated service times.", 12, COLORS["muted"]))
    write_svg(path, width, height, body)
    return {
        "path": str(path),
        "kind": "e5_modeled_queue_depth",
        "title": "E5 Modeled Verifier Queue Depth",
    }


def rejection_coverage(path: Path, rows: list[dict[str, str]]) -> dict | None:
    totals: dict[str, float] = {}
    for row in paper_rows(rows):
        reason = row.get("reason_class") or ""
        if reason == "other" or reason == "":
            continue
        totals[reason] = totals.get(reason, 0.0) + as_float(row.get("count"))
    if not totals:
        return None
    labels = sorted(totals)
    rendered = grouped_bar_chart(
        path,
        "E7 Adversarial Rejection Coverage",
        "Validation-passing local adversarial rows; each required rejection class is represented.",
        labels,
        [("rejections", [totals[label] for label in labels], COLORS["orange"])],
        "count",
        "Scope: local synthetic negative controls, not live mixed-rate adversarial traffic.",
    )
    rendered["kind"] = "e7_rejection_coverage"
    return rendered


def latency_p95(path: Path, rows: list[dict[str, str]]) -> dict | None:
    grouped: dict[tuple[str, str], list[float]] = {}
    wanted_names = {"prepare", "submit", "observe", "event", "reject", "readmit", "all_steps"}
    for row in paper_rows(rows):
        name = row.get("name") or ""
        if name not in wanted_names:
            continue
        scenario = row.get("scenario") or "unknown"
        grouped.setdefault((scenario, name), []).append(as_float(row.get("p95")))
    summarized = [
        (f"{scenario}:{name}", mean(values) / 1_000_000.0)
        for (scenario, name), values in grouped.items()
        if values
    ]
    summarized.sort(key=lambda item: item[1], reverse=True)
    summarized = summarized[:12]
    if not summarized:
        return None
    labels = [label for label, _value in summarized]
    values = [value for _label, value in summarized]
    rendered = grouped_bar_chart(
        path,
        "Stage Latency P95",
        "Mean p95 by scenario/stage over admitted latency-summary rows.",
        labels,
        [("p95", values, COLORS["violet"])],
        "milliseconds",
        "Scope: harness-local timing unless the row's chain evidence label states otherwise.",
    )
    rendered["kind"] = "latency_p95_by_stage"
    return rendered


def render_all(aggregate_dir: Path, out_dir: Path, allow_incomplete: bool) -> dict:
    package_path = aggregate_dir / "paper-package.json"
    figures_dir = aggregate_dir / "figures"
    if not package_path.exists():
        raise SystemExit(f"missing {package_path}")
    if not figures_dir.exists():
        raise SystemExit(f"missing {figures_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    package = read_json(package_path)
    require_complete_package(package, package_path, allow_incomplete)
    input_root = suite_input_root(package, aggregate_dir)
    counts_rows = read_csv(figures_dir / "counts.csv")
    resource_rows = read_csv(figures_dir / "resource-summary.csv")
    rejection_rows = read_csv(figures_dir / "rejection-reasons.csv")
    latency_rows = read_csv(figures_dir / "latency-summary.csv")
    queue_rows: list[dict[str, str]] = []
    for queue_path in sorted(figures_dir.glob("queue-timeseries*.csv")):
        queue_rows.extend(read_csv(queue_path))

    outputs: list[dict] = []
    outputs.append(suite_coverage(out_dir / "suite-coverage.svg", package))
    for rendered in [
        e2_prover_latency_cdf(out_dir / "e2-prover-latency-cdf.svg", package, input_root),
        e3_verifier_latency(out_dir / "e3-verifier-latency.svg", package, input_root),
        e3_verifier_throughput(out_dir / "e3-verifier-throughput.svg", package, input_root),
        e8_retention_namespace(out_dir / "e8-retention-namespace.svg", package),
        e9_envelope_size_breakdown(out_dir / "e9-envelope-size-breakdown.svg", resource_rows),
        mempool_scale_counts(out_dir / "mempool-scale-prepared.svg", counts_rows),
        e5_queue_heatmap(out_dir / "e5-modeled-queue-depth.svg", queue_rows),
        rejection_coverage(out_dir / "e7-rejection-coverage.svg", rejection_rows),
        latency_p95(out_dir / "stage-latency-p95.svg", latency_rows),
    ]:
        if rendered is not None:
            outputs.append(rendered)
    outputs = [enrich_output(output) for output in outputs]

    manifest = {
        "aggregate_dir": str(aggregate_dir),
        "allow_incomplete": allow_incomplete,
        "figure_index": {
            "csv": str(out_dir / "figure-index.csv"),
            "markdown": str(out_dir / "figure-index.md"),
        },
        "figure_source_dir": str(figures_dir),
        "input_root": str(input_root),
        "paper_package": str(package_path),
        "suite_summary": package.get("suite_summary"),
        "input_rows": {
            "counts": len(counts_rows),
            "latency_summary": len(latency_rows),
            "queue_timeseries": len(queue_rows),
            "rejection_reasons": len(rejection_rows),
            "resource_summary": len(resource_rows),
        },
        "outputs": outputs,
    }
    write_figure_index(out_dir, manifest)
    write_text_atomic(
        out_dir / "manifest.json",
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
    )
    return manifest


def main() -> None:
    args = parse_args()
    aggregate_dir = args.aggregate_dir.resolve()
    out_dir = (args.out or aggregate_dir / "paper-figures").resolve()
    manifest = render_all(aggregate_dir, out_dir, args.allow_incomplete)
    print(f"rendered {len(manifest['outputs'])} figures to {out_dir}")


if __name__ == "__main__":
    main()
