#!/usr/bin/env python3
"""Recompute Phase 2 summary metrics from stored per-run measurements.

This does not run the analyzer.  It re-aggregates the `runs_detail` entries in
an existing `phase2_openmp.json`, which is useful when metric definitions
change but the measured observations are still valid.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import benchmark_parallel as bp


def main(argv: list[str]) -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=repo / "results" / "phase2_openmp.json",
    )
    parser.add_argument("--results-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    source = args.input.resolve()
    results_dir = (args.results_dir or source.parent).resolve()
    payload = json.loads(source.read_text())
    detail = [run for run in payload["runs_detail"] if isinstance(run["run"], int)]

    dataset_order: list[str] = []
    configuration_order: list[str] = []
    for row in payload["summary"]:
        if row["dataset"] not in dataset_order:
            dataset_order.append(str(row["dataset"]))
        if row["configuration"] not in configuration_order:
            configuration_order.append(str(row["configuration"]))

    summary: list[dict[str, object]] = []
    for dataset in dataset_order:
        reference = next(
            row for row in payload["summary"] if row["dataset"] == dataset
        )
        dataset_rows: list[dict[str, object]] = []
        for configuration in configuration_order:
            runs = [
                run
                for run in detail
                if run["dataset"] == dataset
                and run["configuration"] == configuration
            ]
            if not runs:
                continue
            if len(runs) != int(payload["runs"]):
                raise RuntimeError(
                    f"{dataset} {configuration}: expected {payload['runs']} "
                    f"measured runs, found {len(runs)}"
                )
            dataset_rows.append(
                bp.aggregate(
                    dataset,
                    int(reference["records"]),
                    int(reference["input_bytes"]),
                    configuration,
                    int(runs[0]["threads"]),
                    bool(runs[0]["parallel"]),
                    runs,
                )
            )

        bp.apply_speedups(dataset_rows)
        baseline = dataset_rows[0]
        for row in dataset_rows[1:]:
            for field in ("valid_records", "malformed_records", "findings"):
                if row[field] != baseline[field]:
                    raise RuntimeError(
                        f"{dataset} {row['configuration']}: {field} differs "
                        f"from the sequential baseline"
                    )
        summary.extend(dataset_rows)

    payload["summary"] = summary
    payload["metric_definitions"] = {
        "speedup_vs_sequential": "sequential median / openmp median",
        "efficiency_vs_sequential": "speedup_vs_sequential / threads",
        "speedup_vs_one_thread": "openmp-1 median / openmp-N median",
        "efficiency_vs_one_thread": "speedup_vs_one_thread / threads",
    }

    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "phase2_openmp.json"
    csv_path = results_dir / "phase2_openmp.csv"
    markdown_path = results_dir / "phase2_openmp.md"
    json_path.write_text(json.dumps(payload, indent=2) + "\n")
    bp.write_summary_csv(csv_path, summary)
    markdown_path.write_text(
        bp.markdown_report(
            summary,
            payload["environment"],
            int(payload["seed"]),
            int(payload["runs"]),
            int(payload["warmups"]),
        )
    )

    for row in summary:
        print(
            f"{row['dataset']} {row['configuration']}: "
            f"internal={float(row['median_internal_seconds']):.3f}s "
            f"vs-seq={bp.optional_float(row['speedup_vs_sequential'], '.3f')} "
            f"scaling={bp.optional_float(row['speedup_vs_one_thread'], '.3f')} "
            f"efficiency={bp.optional_float(row['efficiency_vs_one_thread'], '.3f')}"
        )
    print(f"wrote {json_path}")
    print(f"wrote {csv_path}")
    print(f"wrote {markdown_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
