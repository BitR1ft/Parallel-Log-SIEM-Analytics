#!/usr/bin/env python3
"""Reproducible sequential-baseline benchmark for the log analyzer.

The harness deliberately measures only the analyzer process.  Synthetic input
files are produced once by build/gen_dataset (which is not part of any timing)
and then reused.  Each dataset gets one untimed warm-up run to populate the
page cache, followed by a configurable number of measured runs.

Reported timings:
  * wall_seconds     -- external wall clock around the whole process
  * internal_seconds -- analyzer's own steady_clock measurement, printed by
                        --quiet, covering parsing + analysis but not process
                        start-up or report formatting
  * throughput       -- valid records / internal_seconds

The raw per-run observations are written next to the summary so the aggregate
table can be audited or re-analysed.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_SIZES = (100_000, 1_000_000, 5_000_000, 10_000_000)
DEFAULT_SEED = 426
DEFAULT_RUNS = 5
DEFAULT_WARMUPS = 1

SUMMARY_FIELDS = [
    "dataset",
    "records",
    "input_bytes",
    "input_mib",
    "runs",
    "median_wall_seconds",
    "min_wall_seconds",
    "max_wall_seconds",
    "median_internal_seconds",
    "min_internal_seconds",
    "max_internal_seconds",
    "median_records_per_second",
    "median_mib_per_second",
    "valid_records",
    "malformed_records",
    "findings",
]

RUN_FIELDS = [
    "dataset",
    "records",
    "input_bytes",
    "run",
    "wall_seconds",
    "internal_seconds",
    "records_per_second",
    "valid_records",
    "malformed_records",
    "findings",
]


def run_command(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def capture(command: list[str], fallback: str = "unavailable") -> str:
    try:
        completed = run_command(command, check=False)
    except OSError:
        return fallback
    text = (completed.stdout or completed.stderr).strip()
    return text if text else fallback


def environment_report(repo: Path, build_dir: Path) -> str:
    lines: list[str] = []
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines.append(f"captured_utc={now}")
    lines.append(f"platform={platform.platform()}")
    lines.append(f"kernel={capture(['uname', '-srm'])}")
    lines.append(f"distribution={capture(['bash', '-lc', 'source /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\"'])}")

    cpu_model = "unavailable"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    cpu_max_mhz = "unavailable"
    lscpu_text = capture(["lscpu"], fallback="")
    for line in lscpu_text.splitlines():
        if line.strip().startswith("CPU max MHz:"):
            cpu_max_mhz = line.split(":", 1)[1].strip()
            break
    lines.append(f"cpu_model={cpu_model}")
    lines.append(f"logical_cpus={os.cpu_count()}")
    lines.append(f"cpu_max_mhz={cpu_max_mhz}")

    meminfo = Path("/proc/meminfo")
    memory = "unavailable"
    if meminfo.exists():
        for line in meminfo.read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                memory = line.split(":", 1)[1].strip()
                break
    lines.append(f"memory_total={memory}")
    compiler_version = capture(["g++", "--version"])
    lines.append(
        f"compiler={compiler_version.splitlines()[0] if compiler_version != 'unavailable' else 'unavailable'}"
    )
    lines.append(f"python={platform.python_version()}")
    lines.append(f"repo={repo}")
    lines.append(f"git_head={capture(['git', '-C', str(repo), 'rev-parse', 'HEAD'])}")
    lines.append(f"git_status={capture(['git', '-C', str(repo), 'status', '--porcelain']).replace(chr(10), '; ')}")
    lines.append(f"analyzer={build_dir / 'log_analyzer'}")
    lines.append(f"generator={build_dir / 'gen_dataset'}")
    lines.append("cxxflags=-O2 -std=c++17 -Wall -Wextra -Wpedantic")
    lines.append("threads=1 (sequential baseline; no OpenMP/MPI)")
    return "\n".join(lines) + "\n"


def parse_quiet_line(line: str) -> dict[str, int | float]:
    values: dict[str, int | float] = {}
    for token in line.strip().split():
        if "=" not in token:
            continue
        key, raw = token.split("=", 1)
        if key == "processing_seconds":
            values[key] = float(raw)
        else:
            values[key] = int(raw)
    required = {"processed", "valid", "malformed", "findings", "processing_seconds"}
    if not required.issubset(values):
        raise RuntimeError(f"unexpected --quiet output: {line!r}")
    return values


def measure_once(analyzer: Path, dataset: Path, records: int) -> dict[str, int | float]:
    started = time.perf_counter()
    completed = subprocess.run(
        [str(analyzer), str(dataset), "--quiet"],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wall_seconds = time.perf_counter() - started
    if completed.returncode != 0:
        raise RuntimeError(
            f"analyzer failed for {dataset} (exit {completed.returncode}): "
            f"{completed.stderr.strip()}"
        )
    parsed = parse_quiet_line(completed.stdout)
    if parsed["processed"] != records:
        raise RuntimeError(
            f"{dataset}: expected {records} processed records, got {parsed['processed']}"
        )
    if parsed["valid"] != records:
        raise RuntimeError(
            f"{dataset}: expected {records} valid records, got {parsed['valid']}"
        )
    return {
        "wall_seconds": wall_seconds,
        "internal_seconds": float(parsed["processing_seconds"]),
        "records_per_second": records / float(parsed["processing_seconds"]),
        "valid_records": int(parsed["valid"]),
        "malformed_records": int(parsed["malformed"]),
        "findings": int(parsed["findings"]),
    }


def ensure_dataset(
    generator: Path,
    path: Path,
    records: int,
    seed: int,
    regenerate: bool,
) -> None:
    if path.exists() and not regenerate:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[generate] {records:,} records -> {path}", flush=True)
    started = time.perf_counter()
    completed = run_command(
        [
            str(generator),
            "--records",
            str(records),
            "--seed",
            str(seed),
            "--output",
            str(path),
        ]
    )
    elapsed = time.perf_counter() - started
    print(f"[generate] done in {elapsed:.2f}s: {completed.stdout.strip()}", flush=True)


def aggregate(
    dataset_name: str,
    records: int,
    input_bytes: int,
    runs: list[dict[str, int | float]],
) -> dict[str, object]:
    wall = [float(run["wall_seconds"]) for run in runs]
    internal = [float(run["internal_seconds"]) for run in runs]
    throughput = [float(run["records_per_second"]) for run in runs]
    median_internal = statistics.median(internal)
    return {
        "dataset": dataset_name,
        "records": records,
        "input_bytes": input_bytes,
        "input_mib": input_bytes / (1024 * 1024),
        "runs": len(runs),
        "median_wall_seconds": statistics.median(wall),
        "min_wall_seconds": min(wall),
        "max_wall_seconds": max(wall),
        "median_internal_seconds": median_internal,
        "min_internal_seconds": min(internal),
        "max_internal_seconds": max(internal),
        "median_records_per_second": statistics.median(throughput),
        "median_mib_per_second": (input_bytes / (1024 * 1024)) / median_internal,
        "valid_records": int(runs[-1]["valid_records"]),
        "malformed_records": int(runs[-1]["malformed_records"]),
        "findings": int(runs[-1]["findings"]),
    }


def write_csv(path: Path, fields: list[str], rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row[field] for field in fields})


def markdown_report(
    summary: list[dict[str, object]],
    env_text: str,
    runs: int,
    warmups: int,
    seed: int,
) -> str:
    lines = [
        "# Phase 1 sequential baseline - measured results",
        "",
        "Generated by `scripts/benchmark.py`. Timings are real measurements from",
        "the machine described below, not estimates.",
        "",
        "## Environment",
        "",
        "```text",
        env_text.strip(),
        "```",
        "",
        "## Method",
        "",
        f"- Synthetic CSV datasets generated by `build/gen_dataset --seed {seed}`",
        "  with the documented 30-day span. Generation time is excluded.",
        f"- {warmups} untimed warm-up run per dataset, then {runs} measured runs.",
        "- External wall time covers process start-up, parsing, analysis and the",
        "  one-line `--quiet` output. Internal time is the analyzer's own",
        "  `processing_seconds`, which covers parsing and analysis only.",
        "- Throughput is valid records divided by median internal time. The",
        "  median (not mean) is reported to reduce sensitivity to scheduler noise.",
        "- No other workload was intentionally run during the benchmark, but the",
        "  host is a shared WSL2 laptop and is not an isolated benchmark machine.",
        "",
        "## Results",
        "",
        "| Records | Input (MiB) | Median wall (s) | Min wall (s) | Max wall (s) | Median internal (s) | Throughput (records/s) | Input rate (MiB/s) | Findings |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary:
        lines.append(
            "| {records:,} | {input_mib:.1f} | {median_wall_seconds:.3f} | "
            "{min_wall_seconds:.3f} | {max_wall_seconds:.3f} | "
            "{median_internal_seconds:.3f} | {median_records_per_second:,.0f} | "
            "{median_mib_per_second:.1f} | {findings:,} |".format(**row)
        )
    lines += [
        "",
        "## Files",
        "",
        "- `results/phase1_runs.csv` - every measured and warm-up observation.",
        "- `results/phase1_baseline.csv` - median/min/max summary.",
        "- `results/phase1_environment.txt` - captured machine and build metadata.",
        "",
        "## Interpretation",
        "",
        "The sequential implementation streams the input once, keeps per-IP",
        "timestamp vectors, and evaluates all five rules at finalisation. Its",
        "runtime therefore scales roughly linearly with record count; the largest",
        "dataset is limited primarily by parsing and string handling, not by rule",
        "evaluation. These numbers are the reference against which the OpenMP,",
        "MPI and hybrid phases must be compared on the same machine and datasets.",
        "",
        "Absolute numbers are not portable: WSL2, CPU frequency scaling, page-cache",
        "state and host contention all affect them. Use the included harness to",
        "re-measure on the target machine.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    repo_default = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--records",
        default=",".join(str(value) for value in DEFAULT_SIZES),
        help="comma-separated record counts (default: 100000,1000000,5000000,10000000)",
    )
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--repo", type=Path, default=repo_default)
    parser.add_argument("--build-dir", type=Path, default=None)
    parser.add_argument("--datasets-dir", type=Path, default=None)
    parser.add_argument("--results-dir", type=Path, default=None)
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="regenerate datasets even if they already exist",
    )
    args = parser.parse_args(argv)

    if args.runs < 1:
        parser.error("--runs must be at least 1")
    if args.warmups < 0:
        parser.error("--warmups cannot be negative")

    try:
        sizes = [int(value) for value in args.records.split(",") if value.strip()]
    except ValueError:
        parser.error("--records must be a comma-separated list of integers")
    if not sizes or any(size <= 0 for size in sizes):
        parser.error("--records values must be positive")

    repo = args.repo.resolve()
    build_dir = (args.build_dir or repo / "build").resolve()
    datasets_dir = (args.datasets_dir or repo / "data" / "generated").resolve()
    results_dir = (args.results_dir or repo / "results").resolve()

    analyzer = build_dir / "log_analyzer"
    generator = build_dir / "gen_dataset"
    if not analyzer.is_file() or not os.access(analyzer, os.X_OK):
        print(f"error: missing executable {analyzer}; run `make` first", file=sys.stderr)
        return 2
    if not generator.is_file() or not os.access(generator, os.X_OK):
        print(f"error: missing executable {generator}; run `make` first", file=sys.stderr)
        return 2

    results_dir.mkdir(parents=True, exist_ok=True)
    env_text = environment_report(repo, build_dir)
    (results_dir / "phase1_environment.txt").write_text(env_text)

    print(env_text.strip(), flush=True)

    all_runs: list[dict[str, object]] = []
    summary: list[dict[str, object]] = []

    for records in sizes:
        dataset_name = f"logs_{records // 1000}k.csv" if records % 1_000_000 else f"logs_{records // 1_000_000}m.csv"
        dataset = datasets_dir / dataset_name
        ensure_dataset(generator, dataset, records, args.seed, args.regenerate)
        input_bytes = dataset.stat().st_size
        print(
            f"[dataset] {records:,} records, {input_bytes / (1024 * 1024):.1f} MiB: {dataset}",
            flush=True,
        )

        for warmup in range(1, args.warmups + 1):
            print(f"[warmup {warmup}/{args.warmups}] {dataset_name}", flush=True)
            observation = measure_once(analyzer, dataset, records)
            all_runs.append(
                {
                    "dataset": dataset_name,
                    "records": records,
                    "input_bytes": input_bytes,
                    "run": f"warmup-{warmup}",
                    **observation,
                }
            )

        measured: list[dict[str, int | float]] = []
        for run in range(1, args.runs + 1):
            observation = measure_once(analyzer, dataset, records)
            measured.append(observation)
            all_runs.append(
                {
                    "dataset": dataset_name,
                    "records": records,
                    "input_bytes": input_bytes,
                    "run": run,
                    **observation,
                }
            )
            print(
                f"[run {run}/{args.runs}] {dataset_name}: "
                f"wall={observation['wall_seconds']:.3f}s "
                f"internal={observation['internal_seconds']:.3f}s "
                f"throughput={observation['records_per_second']:,.0f} records/s",
                flush=True,
            )

        row = aggregate(dataset_name, records, input_bytes, measured)
        summary.append(row)
        print(
            f"[summary] {dataset_name}: median wall={row['median_wall_seconds']:.3f}s, "
            f"median internal={row['median_internal_seconds']:.3f}s, "
            f"median throughput={row['median_records_per_second']:,.0f} records/s",
            flush=True,
        )

    write_csv(results_dir / "phase1_runs.csv", RUN_FIELDS, all_runs)
    write_csv(results_dir / "phase1_baseline.csv", SUMMARY_FIELDS, summary)
    (results_dir / "phase1_baseline.md").write_text(
        markdown_report(summary, env_text, args.runs, args.warmups, args.seed)
    )
    (results_dir / "phase1_baseline.json").write_text(
        json.dumps(
            {
                "seed": args.seed,
                "runs": args.runs,
                "warmups": args.warmups,
                "environment": env_text,
                "summary": summary,
                "observations": all_runs,
            },
            indent=2,
        )
        + "\n"
    )

    print(f"[done] wrote results to {results_dir}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
