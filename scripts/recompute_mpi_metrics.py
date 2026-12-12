#!/usr/bin/env python3
"""Recompute Phase 3 weak-efficiency metrics from stored measurements.

This does not run the analyzer.  It reloads `results/phase3_mpi.json` and
recomputes only the weak-efficiency columns using the correct weak-scaling
reference: the 1-rank median on the smallest dataset of the campaign.  The
measured per-configuration medians are left untouched.

This is useful because an earlier version of `benchmark_mpi.py` normalised
weak efficiency inside each dataset, which duplicated strong-scaling
efficiency instead of measuring time-to-solution at fixed work per rank.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import benchmark_mpi as bm


def weak_efficiency(rows: list[dict[str, object]],
                    baseline_name: str) -> None:
    if not rows:
        return
    first_dataset = str(rows[0]["dataset"])
    baseline = next(
        (
            row
            for row in rows
            if row["dataset"] == first_dataset
            and row["configuration"] == baseline_name
        ),
        None,
    )
    if baseline is None:
        raise RuntimeError(
            f"missing {baseline_name} baseline for {first_dataset}"
        )
    baseline_seconds = float(baseline["median_internal_seconds"])
    for row in rows:
        paired = row.get("paired_weak_efficiency")
        if paired is not None:
            row["weak_efficiency"] = paired
            continue
        row["weak_efficiency"] = (
            baseline_seconds / float(row["median_internal_seconds"])
        )


def main(argv: list[str]) -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=repo / "results" / "phase3_mpi.json",
    )
    parser.add_argument("--results-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    source = args.input.resolve()
    results_dir = (args.results_dir or source.parent).resolve()
    payload = json.loads(source.read_text())

    strong = payload["strong_scaling"]
    weak = payload["weak_scaling"]
    weak_hybrid = payload["weak_scaling_hybrid"]

    weak_efficiency(weak, "mpi-1")
    weak_efficiency(weak_hybrid, "hybrid-1x2")

    payload["metric_definitions"] = {
        "strong_speedup": "same-session mpi-1 median / configuration median",
        "strong_efficiency": "strong_speedup / total workers",
        "weak_efficiency": (
            "1-rank median on the first (smallest) dataset / "
            "N-rank median at the same records per rank"
        ),
    }

    summary = [*strong, *weak, *weak_hybrid]
    json_path = results_dir / "phase3_mpi.json"
    csv_path = results_dir / "phase3_mpi.csv"
    markdown_path = results_dir / "phase3_mpi.md"

    json_path.write_text(json.dumps(payload, indent=2) + "\n")
    bm.write_summary_csv(csv_path, summary)
    markdown_path.write_text(
        bm.markdown_report(
            strong,
            weak,
            weak_hybrid,
            payload["environment"],
            int(payload["seed"]),
            int(payload["runs"]),
            int(payload["warmups"]),
            int(payload["weak_records_per_rank"]),
        )
    )

    for campaign, rows in (("weak", weak), ("weak-hybrid", weak_hybrid)):
        for row in rows:
            print(
                f"{campaign} {row['dataset']} {row['configuration']}: "
                f"internal={float(row['median_internal_seconds']):.3f}s "
                f"weak-efficiency="
                f"{bm.optional_float(row['weak_efficiency'], '.3f')}"
            )
    print(f"wrote {json_path}")
    print(f"wrote {csv_path}")
    print(f"wrote {markdown_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
