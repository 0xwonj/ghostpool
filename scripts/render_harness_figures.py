#!/usr/bin/env python3
"""Render paper figures from GhostPool harness figure-input CSVs.

The Rust harness owns experiment execution and metric generation. This script
is presentation-only: it reads figure-input CSVs, performs unit conversion for
axes, and writes deterministic PDF/PNG figures.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Iterable

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


CSV_FILES = [
    "admission-load.csv",
    "invalid-workload.csv",
    "proof-cost.csv",
    "proof-cost-samples.csv",
    "verifier-throughput.csv",
    "mempool-verify-stress.csv",
    "bandwidth-overhead.csv",
    "nullifier-conflict.csv",
    "retention-reorg.csv",
]

PALETTE = {
    "blue": "#0072B2",
    "orange": "#E69F00",
    "green": "#009E73",
    "red": "#D55E00",
    "purple": "#CC79A7",
    "sky": "#56B4E9",
    "yellow": "#F0E442",
    "ink": "#202020",
    "muted": "#666666",
    "grid": "#D9D9D9",
}

# Labels for the invalid-workload rejection classes emitted by the harness
# (crates/harness/src/execution/admission_runtime.rs). Keep this in sync with
# the emitted class names; unknown classes fall back to the raw string.
CLASS_LABELS = {
    "malformed-envelope": "Malformed",
    "invalid-proof": "Bad proof",
    "duplicate-resubmission": "Duplicate\nslot",
    "stale-anchor": "Stale anchor",
    "underpriced-public-meta": "Underpriced",
    "insufficient-replacement-bump": "Low bump",
    "equivocation-replacement": "Equivocation",
    "confirmed-nullifier-resubmission": "Confirmed\nresubmit",
    "mixed": "Mixed",
}

CLASS_ORDER = [
    "malformed-envelope",
    "stale-anchor",
    "underpriced-public-meta",
    "duplicate-resubmission",
    "insufficient-replacement-bump",
    "equivocation-replacement",
    "invalid-proof",
    "confirmed-nullifier-resubmission",
    "mixed",
]

COMPONENT_LABELS = {
    "baseline-signed-tx": "Plain\nEIP-1559 tx",
    "ciphertext": "Ciphertext",
    "public-input": "Public\ninput",
    "proof": "Proof\nonly",
    "envelope": "Envelope\n+ proof",
    "builder-visible-candidate": "Candidate",
    "confirmed-nullifier": "Nullifier",
}

COMPONENT_ORDER = [
    "envelope",
    "proof",
    "baseline-signed-tx",
    "ciphertext",
    "public-input",
    "builder-visible-candidate",
    "confirmed-nullifier",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render GhostPool harness paper figures from figure-input CSV directories."
    )
    parser.add_argument(
        "--input",
        action="append",
        type=Path,
        required=True,
        help="Figure-input directory, or a run root containing a figures/ directory. Repeatable.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("target/harness/figures"),
        help="Output directory for rendered figures.",
    )
    parser.add_argument(
        "--format",
        action="append",
        choices=["pdf", "png", "svg"],
        default=None,
        help="Output format. Repeatable. Defaults to pdf and png.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    formats = args.format or ["pdf", "png"]
    inputs = [figure_dir(path) for path in args.input]
    args.out.mkdir(parents=True, exist_ok=True)

    setup_style()
    tables = load_inputs(inputs)
    outputs: list[str] = []

    renderers = [
        ("admission-load", render_admission_load),
        ("invalid-workload", render_invalid_workload),
        ("sp1-proof-cost", render_proof_cost),
        ("sp1-proof-cost-cdf", render_proof_cost_cdf),
        ("verifier-throughput", render_verifier_throughput),
        ("mempool-verify-stress", render_mempool_verify_stress),
        ("size", render_bandwidth_overhead),
        ("appendix-nullifier-conflict", render_nullifier_table),
        ("appendix-retention-reorg", render_retention_table),
    ]
    for stem, renderer in renderers:
        written = renderer(tables, args.out, stem, formats)
        outputs.extend(str(path.name) for path in written)

    if not outputs:
        raise SystemExit("no figures rendered; check --input paths")

    manifest = {
        "inputs": [str(path) for path in inputs],
        "outputs": sorted(outputs),
        "formats": formats,
    }
    (args.out / "rendered-figures.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def setup_style() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "axes.edgecolor": PALETTE["ink"],
            "axes.labelcolor": PALETTE["ink"],
            "axes.linewidth": 0.8,
            "axes.grid": True,
            "grid.color": PALETTE["grid"],
            "grid.linewidth": 0.45,
            "grid.alpha": 0.8,
            "grid.linestyle": "-",
            "font.family": "serif",
            "font.serif": ["DejaVu Serif"],
            "font.size": 8,
            "axes.titlesize": 9,
            "axes.labelsize": 8,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "legend.fontsize": 7,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.03,
        }
    )


def figure_dir(path: Path) -> Path:
    if (path / "figures").is_dir():
        return path / "figures"
    return path


def load_inputs(paths: Iterable[Path]) -> dict[str, pd.DataFrame]:
    tables: dict[str, list[pd.DataFrame]] = {name: [] for name in CSV_FILES}
    for directory in paths:
        for name in CSV_FILES:
            path = directory / name
            if path.exists():
                tables[name].append(pd.read_csv(path))

    merged: dict[str, pd.DataFrame] = {}
    for name, frames in tables.items():
        if frames:
            merged[name] = pd.concat(frames, ignore_index=True)
        else:
            merged[name] = pd.DataFrame()
    return merged


def numeric(series: pd.Series, default: float = 0.0) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(default)


def require_column(row: pd.Series, column: str) -> object:
    """Return a cell value, failing loudly if the figure input lacks the column.

    Paper tables must never render a silently blank cell because a reducer
    metric was renamed, so a missing column is a hard error rather than "".
    """
    if column not in row.index:
        raise KeyError(
            f"figure input is missing expected column '{column}'; "
            f"available columns: {sorted(row.index)}"
        )
    return row[column]


def render_admission_load(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = tables["admission-load.csv"].copy()
    if df.empty:
        return []
    if "proof_kind" in df:
        preferred = df[df["proof_kind"] == "insecure-native"].copy()
        if not preferred.empty:
            df = preferred

    for column in [
        "workload_arrival_rate",
        "workload_pool_size",
        "throughput_per_block",
        "builder_capacity",
        "inclusion_delay_p95_blocks",
    ]:
        df[column] = numeric(df[column])
    df = df.sort_values(["workload_pool_size", "workload_arrival_rate"])

    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.35), constrained_layout=True)
    colors = [PALETTE["blue"], PALETTE["orange"], PALETTE["green"]]
    for index, (pool_size, group) in enumerate(df.groupby("workload_pool_size")):
        group = group.sort_values("workload_arrival_rate")
        label = f"pool {int(pool_size)}"
        axes[0].plot(
            group["workload_arrival_rate"],
            group["throughput_per_block"],
            marker="o",
            linewidth=1.6,
            markersize=4,
            color=colors[index % len(colors)],
            label=label,
        )
        axes[1].plot(
            group["workload_arrival_rate"],
            group["inclusion_delay_p95_blocks"],
            marker="s",
            linewidth=1.4,
            markersize=4,
            color=colors[index % len(colors)],
            label=label,
        )

    capacity = int(df["builder_capacity"].max())
    axes[0].axhline(
        capacity,
        color=PALETTE["muted"],
        linestyle="--",
        linewidth=1.0,
        label=f"builder cap {capacity}",
    )
    axes[0].set_title("Admission throughput")
    axes[0].set_xlabel("arrival rate (tx/block)")
    axes[0].set_ylabel("included throughput (tx/block)")
    axes[0].legend(frameon=False, loc="best")
    axes[0].set_ylim(bottom=0)

    axes[1].set_title("Inclusion delay")
    axes[1].set_xlabel("arrival rate (tx/block)")
    axes[1].set_ylabel("p95 delay (blocks)")
    axes[1].set_ylim(bottom=0)
    axes[1].legend(frameon=False, loc="best")
    clean_axes(axes)
    return save_figure(fig, out, stem, formats)


def render_invalid_workload(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = tables["invalid-workload.csv"].copy()
    if df.empty:
        return []
    df["workload_invalid_fraction"] = numeric(df["workload_invalid_fraction"])
    df["pre_proof_rejection_count"] = numeric(df["pre_proof_rejection_count"])
    df["post_proof_rejection_count"] = numeric(df["post_proof_rejection_count"])
    df["builder_visible_candidate_pollution"] = numeric(
        df["builder_visible_candidate_pollution"]
    )
    df = df[df["workload_invalid_fraction"] > 0].copy()
    if df.empty:
        return []

    fractions = sorted(df["workload_invalid_fraction"].unique())
    fig, axes = plt.subplots(
        1,
        len(fractions),
        figsize=(6.8, 2.65),
        sharey=True,
        constrained_layout=True,
    )
    if len(fractions) == 1:
        axes = [axes]

    max_rejections = 0.0
    for ax, fraction in zip(axes, fractions):
        group = df[df["workload_invalid_fraction"] == fraction].copy()
        group["_order"] = (
            group["rejection_class"]
            .map({name: index for index, name in enumerate(CLASS_ORDER)})
            .fillna(len(CLASS_ORDER))
        )
        group = group.sort_values("_order")
        x = np.arange(len(group))
        pre = group["pre_proof_rejection_count"].to_numpy()
        post = group["post_proof_rejection_count"].to_numpy()
        max_rejections = max(max_rejections, float(np.max(pre + post)))
        ax.bar(x, pre, color=PALETTE["blue"], label="pre-proof")
        ax.bar(x, post, bottom=pre, color=PALETTE["red"], label="post-proof")
        ax.set_title(f"invalid fraction {fraction:g}")
        ax.set_xticks(x)
        ax.set_xticklabels(
            [CLASS_LABELS.get(value, value) for value in group["rejection_class"]],
            rotation=35,
            ha="right",
        )
        ax.set_xlabel("rejection class")
        pollution = group["builder_visible_candidate_pollution"].max()
        ax.text(
            0.02,
            0.94,
            f"builder pollution: {pollution:g}",
            transform=ax.transAxes,
            ha="left",
            va="top",
            color=PALETTE["muted"],
            fontsize=7,
            bbox={"facecolor": "white", "edgecolor": "none", "alpha": 0.82, "pad": 1.5},
        )
    axes[0].set_ylabel("rejected tx")
    axes[0].set_ylim(0, max(1.0, max_rejections) * 1.22)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        frameon=False,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.04),
        ncol=2,
    )
    clean_axes(axes)
    return save_figure(fig, out, stem, formats)


def render_proof_cost(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = select_primary_proof_rows(tables["proof-cost.csv"])
    if df.empty:
        return []
    row = df.iloc[0]
    avg_s = float(row["prove_time_per_sample_ms"]) / 1000.0
    p50_s = float(row["prove_p50_ms"]) / 1000.0
    p95_s = float(row["prove_p95_ms"]) / 1000.0
    p99_s = float(row["prove_p99_ms"]) / 1000.0
    proof_bytes = float(row["proof_bytes"])
    public_input_bytes = float(row["public_input_bytes"])
    samples = int(float(row["proof_sample_count"]))
    proof_mode = str(row.get("input_proof_mode", "")).strip()
    mode_title = {
        "sp1-compressed": "SP1 compressed",
        "sp1-groth16": "SP1 Groth16",
        "sp1-plonk": "SP1 PLONK",
    }.get(proof_mode, proof_mode or "Proof")

    fig, ax = plt.subplots(figsize=(3.35, 2.35), constrained_layout=True)
    ax.bar([0], [avg_s], width=0.45, color=PALETTE["blue"], label="mean")
    for x, y, color, label in [
        (0.26, p50_s, PALETTE["green"], "p50"),
        (0.40, p95_s, PALETTE["orange"], "p95"),
        (0.54, p99_s, PALETTE["red"], "p99"),
    ]:
        ax.scatter([x], [y], s=28, marker="D", color=color, label=label, zorder=3)
    ax.set_title(f"{mode_title} proving cost")
    ax.set_ylabel("seconds per proof")
    ax.set_xticks([0])
    ax.set_xticklabels([f"n={samples}"])
    ax.set_xlim(-0.45, 0.9)
    ax.set_ylim(0, max(avg_s, p50_s, p95_s, p99_s) * 1.18)
    ax.text(
        0.96,
        0.07,
        f"proof: {format_bytes(proof_bytes)}\npublic input: {format_bytes(public_input_bytes)}",
        transform=ax.transAxes,
        va="bottom",
        ha="right",
        fontsize=7,
        color=PALETTE["muted"],
        bbox={"facecolor": "white", "edgecolor": "none", "alpha": 0.82, "pad": 1.5},
    )
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.2), ncol=4)
    clean_axes([ax])
    return save_figure(fig, out, stem, formats)


def render_proof_cost_cdf(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = tables["proof-cost-samples.csv"].copy()
    if df.empty:
        return []
    df["prove_elapsed_ms"] = numeric(df["prove_elapsed_ms"])
    df["sample_index"] = numeric(df["sample_index"])
    # Sample 0 is the warmup sample that the aggregate proof-cost metrics
    # exclude; exclude it here too so the CDF matches the reported statistics.
    df = df[df["sample_index"] > 0].copy()
    if df.empty:
        return []

    fig, ax = plt.subplots(figsize=(3.35, 2.35), constrained_layout=True)
    modes = sorted(df["input_proof_mode"].dropna().unique())
    colors = [PALETTE["blue"], PALETTE["orange"], PALETTE["green"], PALETTE["red"]]
    for color, mode in zip(colors, modes):
        samples = np.sort(
            df[df["input_proof_mode"] == mode]["prove_elapsed_ms"].to_numpy() / 1000.0
        )
        if samples.size == 0:
            continue
        ecdf = np.arange(1, samples.size + 1) / samples.size
        ax.step(samples, ecdf, where="post", color=color, label=f"{mode} (n={samples.size})")
    ax.set_xlabel("proving time (s)")
    ax.set_ylabel("fraction of samples")
    ax.set_ylim(0, 1.02)
    ax.legend(frameon=False, loc="lower right", fontsize=7)
    clean_axes([ax])
    return save_figure(fig, out, stem, formats)


def render_verifier_throughput(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = select_primary_verifier_rows(tables["verifier-throughput.csv"])
    if df.empty:
        return []
    for column in [
        "input_workers",
        "verifier_throughput_per_sec",
        "verify_p50_ms",
        "verify_p95_ms",
        "verify_p99_ms",
    ]:
        df[column] = numeric(df[column])
    df = df.sort_values("input_workers")

    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.35), constrained_layout=True)
    axes[0].plot(
        df["input_workers"],
        df["verifier_throughput_per_sec"],
        marker="o",
        linewidth=1.7,
        markersize=4,
        color=PALETTE["blue"],
    )
    axes[0].set_title("Verifier throughput")
    axes[0].set_xlabel("workers")
    axes[0].set_ylabel("verifications/s")
    axes[0].set_xticks(df["input_workers"])
    axes[0].set_ylim(bottom=0)

    for column, color, label in [
        ("verify_p50_ms", PALETTE["green"], "p50"),
        ("verify_p95_ms", PALETTE["orange"], "p95"),
        ("verify_p99_ms", PALETTE["red"], "p99"),
    ]:
        axes[1].plot(
            df["input_workers"],
            df[column],
            marker="o",
            linewidth=1.4,
            markersize=4,
            color=color,
            label=label,
        )
    axes[1].set_title("Verifier latency")
    axes[1].set_xlabel("workers")
    axes[1].set_ylabel("latency (ms)")
    axes[1].set_xticks(df["input_workers"])
    axes[1].set_ylim(bottom=0)
    axes[1].legend(frameon=False, loc="best")
    clean_axes(axes)
    return save_figure(fig, out, stem, formats)


def render_mempool_verify_stress(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = tables["mempool-verify-stress.csv"].copy()
    if df.empty:
        return []
    for column in [
        "input_workers",
        "stress_tx_count",
        "verified_throughput_per_sec",
        "submit_latency_p95_ms",
        "drain_time_ms",
    ]:
        df[column] = numeric(df[column])
    df = df.sort_values(["stress_mode", "input_workers", "stress_tx_count"])

    modes = [mode for mode in ["uniform", "burst"] if mode in set(df["stress_mode"])]
    if not modes:
        modes = sorted(df["stress_mode"].dropna().unique())
    fig, axes = plt.subplots(
        2,
        len(modes),
        figsize=(6.8, 4.05),
        squeeze=False,
        constrained_layout=True,
    )
    colors = [PALETTE["blue"], PALETTE["orange"], PALETTE["green"], PALETTE["red"]]
    handles = []
    labels = []
    for column_index, mode in enumerate(modes):
        mode_df = df[df["stress_mode"] == mode]
        for color_index, (workers, group) in enumerate(mode_df.groupby("input_workers")):
            group = group.sort_values("stress_tx_count")
            label = f"{int(workers)} workers"
            line = axes[0][column_index].plot(
                group["stress_tx_count"],
                group["verified_throughput_per_sec"],
                marker="o",
                linewidth=1.5,
                markersize=3.5,
                color=colors[color_index % len(colors)],
                label=label,
            )[0]
            axes[1][column_index].plot(
                group["stress_tx_count"],
                group["submit_latency_p95_ms"],
                marker="s",
                linewidth=1.4,
                markersize=3.5,
                color=colors[color_index % len(colors)],
                label=label,
            )
            if column_index == 0:
                handles.append(line)
                labels.append(label)
        axes[0][column_index].set_title(f"{mode} submit")
        axes[0][column_index].set_ylabel("verifications/s")
        axes[1][column_index].set_ylabel("p95 submit latency (ms)")
        axes[1][column_index].set_xlabel("submitted tx")
        for ax in [axes[0][column_index], axes[1][column_index]]:
            ax.set_ylim(bottom=0)
            if mode_df["stress_tx_count"].min() > 0 and mode_df["stress_tx_count"].max() >= 16:
                ax.set_xscale("log", base=2)
            ax.set_xticks(sorted(mode_df["stress_tx_count"].unique()))
            ax.get_xaxis().set_major_formatter(plt.ScalarFormatter())
    if handles:
        fig.legend(
            handles,
            labels,
            frameon=False,
            loc="upper center",
            bbox_to_anchor=(0.5, 1.03),
            ncol=min(len(handles), 4),
        )
    clean_axes(axes.flatten())
    return save_figure(fig, out, stem, formats)


def render_bandwidth_overhead(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = select_primary_bandwidth_rows(tables)
    if df.empty:
        return []
    df["value"] = numeric(df["value"])
    df = df[df["component"].isin(["envelope", "proof", "baseline-signed-tx"])].copy()
    if df.empty:
        return []
    df["_order"] = df["component"].map(
        {name: index for index, name in enumerate(COMPONENT_ORDER)}
    )
    df = df.sort_values("_order")

    fig, ax = plt.subplots(figsize=(3.35, 2.35), constrained_layout=True)
    x = np.arange(len(df))
    colors = [PALETTE["blue"], PALETTE["orange"], PALETTE["green"]]
    ax.bar(x, df["value"], color=colors[: len(df)])
    ax.set_yscale("log")
    ax.set_title("Size comparison")
    ax.set_ylabel("bytes (log scale)")
    ax.set_xticks(x)
    ax.set_xticklabels(
        [COMPONENT_LABELS.get(value, value) for value in df["component"]],
        rotation=0,
    )
    for index, value in enumerate(df["value"]):
        ax.text(index, value * 1.15, format_bytes(value), ha="center", va="bottom", fontsize=7)
    clean_axes([ax])
    return save_figure(fig, out, stem, formats)


def render_nullifier_table(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = tables["nullifier-conflict.csv"].copy()
    if df.empty:
        return []
    row = df.iloc[0]
    data = [
        ["attempts", require_column(row, "nullifier_attempt_count")],
        ["admitted", require_column(row, "nullifier_admitted_count")],
        ["conflict rejected", require_column(row, "nullifier_conflict_rejection_count")],
        ["shared namespace paths", require_column(row, "namespace_paths_observed")],
    ]
    # DLEQ certificate costs exist only for runs exercising the plaintext path;
    # they are optional columns, so append rather than require.
    if "dleq_verify_p50_us" in row.index and pd.notna(row["dleq_verify_p50_us"]):
        data.extend(
            [
                [
                    "DLEQ certificates",
                    f"{float(row['dleq_certificate_count']):g}",
                ],
                [
                    "DLEQ prove p50",
                    f"{float(row['dleq_prove_p50_us']) / 1000.0:.2f} ms",
                ],
                [
                    "DLEQ verify p50",
                    f"{float(row['dleq_verify_p50_us']) / 1000.0:.2f} ms",
                ],
            ]
        )
    return render_table(out, stem, formats, "Nullifier conflict trace", data)


def render_retention_table(
    tables: dict[str, pd.DataFrame], out: Path, stem: str, formats: list[str]
) -> list[Path]:
    df = tables["retention-reorg.csv"].copy()
    if df.empty:
        return []
    row = df.iloc[0]
    data = [
        ["retained", require_column(row, "confirmed_store_retained")],
        ["pruned", require_column(row, "confirmed_store_pruned")],
        ["rolled back", require_column(row, "confirmed_store_rolled_back")],
        ["final pool size", require_column(row, "final_pool_size")],
    ]
    return render_table(out, stem, formats, "Retention and reorg trace", data)


def render_table(
    out: Path,
    stem: str,
    formats: list[str],
    title: str,
    data: list[list[str]],
) -> list[Path]:
    fig, ax = plt.subplots(figsize=(3.35, 1.65), constrained_layout=True)
    ax.axis("off")
    ax.set_title(title, pad=8)
    table = ax.table(
        cellText=data,
        colLabels=["metric", "value"],
        cellLoc="left",
        colLoc="left",
        loc="center",
        colWidths=[0.7, 0.3],
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8)
    table.scale(1.0, 1.25)
    for (row, _column), cell in table.get_celld().items():
        cell.set_edgecolor(PALETTE["grid"])
        cell.set_linewidth(0.5)
        if row == 0:
            cell.set_facecolor("#F3F4F6")
            cell.set_text_props(weight="bold")
    return save_figure(fig, out, stem, formats)


def select_primary_proof_rows(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df
    df = df.copy()
    df["proof_sample_count"] = numeric(df["proof_sample_count"])
    max_samples = df["proof_sample_count"].max()
    return df[df["proof_sample_count"] == max_samples].head(1)


def select_primary_verifier_rows(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df
    df = df.copy()
    df["unique_proof_count"] = numeric(df["unique_proof_count"])
    df["verifier_invocation_count"] = numeric(df["verifier_invocation_count"])
    score = df["unique_proof_count"] * df["verifier_invocation_count"]
    if "run_id" in df and not score.empty:
        totals = score.groupby(df["run_id"]).max()
        selected_run = totals.sort_values(ascending=False).index[0]
        return df[df["run_id"] == selected_run].copy()
    return df


def select_primary_bandwidth_rows(tables: dict[str, pd.DataFrame]) -> pd.DataFrame:
    df = tables["bandwidth-overhead.csv"].copy()
    if df.empty:
        return df
    proof = select_primary_proof_rows(tables["proof-cost.csv"])
    if not proof.empty and "run_id" in df:
        run_id = proof.iloc[0].get("run_id")
        selected = df[df["run_id"] == run_id].copy()
        if not selected.empty:
            return selected
    if "run_id" in df:
        counts = df.groupby("run_id")["component"].count().sort_values(ascending=False)
        return df[df["run_id"] == counts.index[0]].copy()
    return df


def clean_axes(axes: Iterable[plt.Axes]) -> None:
    for ax in axes:
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.tick_params(axis="both", colors=PALETTE["ink"], length=3, width=0.7)
        ax.set_axisbelow(True)


def save_figure(fig: plt.Figure, out: Path, stem: str, formats: list[str]) -> list[Path]:
    written = []
    for fmt in formats:
        path = out / f"{stem}.{fmt}"
        dpi = 220 if fmt == "png" else None
        fig.savefig(path, dpi=dpi)
        written.append(path)
    plt.close(fig)
    return written


def format_bytes(value: float) -> str:
    if not math.isfinite(value):
        return "n/a"
    units = ["B", "KiB", "MiB", "GiB"]
    size = float(value)
    for unit in units:
        if abs(size) < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{size:.0f} {unit}"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{value:.0f} B"


if __name__ == "__main__":
    main()
