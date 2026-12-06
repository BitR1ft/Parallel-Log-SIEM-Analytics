#!/usr/bin/env python3
"""Benchmark the OpenMP build against the sequential baseline.

The harness measures the analyzer process only.  Synthetic datasets are
generated once by build/gen_dataset (outside any timing), each configuration
gets one untimed warm-up run, and every reported value is a median over the
measured runs.

Two baselines are reported:

* end-to-end speedup = sequential median / OpenMP median.  The sequential
  build uses buffered ifstream while the OpenMP build uses mmap, so this
  ratio includes a different I/O path.
* parallel scaling = OpenMP 1-thread median / OpenMP N-thread median.  This
  uses the same parser and mmap path, so it is the baseline for efficiency.

Efficiency is scaling speedup divided by the number of threads.  The
1-thread OpenMP row is therefore exactly 1.000 by construction.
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

DEFAULT_SIZES = (100_000, 1_000_000, 5_000_000)
DEFAULT_THREADS = (1, 2, 4, 8)
DEFAULT_SEED = 426
DEFAULT_RUNS = 5
DEFAULT_WARMUPS = 1

SUMMARY_FIELDS = [
    "dataset",
    "records",
    "input_bytes",
    "configuration",
    "threads",
    "parallel",
    "runs",
    "median_wall_seconds",
    "min_wall_seconds",
    "max_wall_seconds",
    "median_internal_seconds",
    "min_internal_seconds",
    "max_internal_seconds",
    "median_records_per_second",
    "speedup_vs_sequential",
    "efficiency_vs_sequential",
    "speedup_vs_one_thread",
    "efficiency_vs_one_thread",
    "valid_records",
    "malformed_records",
    "findings",
]


def capture(command: list[str], fallback: str = "unavailable") -> str:
    try:
        completed = subprocess.run(
            command,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return fallback
    if completed.returncode != 0:
        return fallback
    return completed.stdout.strip()


def environment_report(repo: Path, build_dir: Path) -> str:
    lines = [f"captured_utc={dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}"]
    lines.append(f"platform={platform.platform()}")
    lines.append(f"kernel={platform.release()}")
    lines.append(f"distribution={capture(['lsb_release', '-ds'])}")

    cpu_model = "unavailable"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    lines.append(f"cpu_model={cpu_model}")
    lines.append(f"logical_cpus={os.cpu_count()}")
    lines.append(f"nproc={capture(['nproc'])}")

    memory = "unavailable"
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                memory = line.split(":", 1)[1].strip()
                break
    lines.append(f"memory_total={memory}")
    lines.append(f"loadavg={capture(['cat', '/proc/loadavg'])}")

    cpu_mhz = "unavailable"
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("cpu mhz"):
                cpu_mhz = line.split(":", 1)[1].strip()
                break
    lines.append(f"cpu_mhz_snapshot={cpu_mhz}")
    governor_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    lines.append(
        f"cpu_governor={governor_path.read_text().strip() if governor_path.exists() else 'unavailable'}"
    )
    lines.append(
        "host_note=WSL2 shared host; absolute times vary with CPU frequency and contention"
    )

    compiler = capture(["g++", "--version"])
    lines.append(
        f"compiler={compiler.splitlines()[0] if compiler != 'unavailable' else 'unavailable'}"
    )
    lines.append(f"python={platform.python_version()}")
    lines.append(f"repo={repo}")
    lines.append(f"git_head={capture(['git', '-C', str(repo), 'rev-parse', 'HEAD'])}")
    status = capture(["git", "-C", str(repo), "status", "--porcelain"])
    lines.append(f"git_dirty={'yes' if status else 'no'}")
    lines.append(f"sequential_binary={build_dir / 'log_analyzer'}")
    lines.append(f"openmp_binary={build_dir / 'log_analyzer_omp'}")
    lines.append("cxxflags=-O2 -std=c++17 -Wall -Wextra -Wpedantic")
    lines.append("openmp_flags=-fopenmp -DUSE_OPENMP")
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


def measure_once(binary: Path, dataset: Path, records: int,
                 extra: list[str]) -> dict[str, int | float]:
    command = [str(binary), str(dataset), "--quiet", *extra]
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wall_seconds = time.perf_counter() - started
    if completed.returncode != 0:
        raise RuntimeError(
            f"analyzer failed ({completed.returncode}): {' '.join(command)}\n"
            f"{completed.stderr.strip()}"
        )
    parsed = parse_quiet_line(completed.stdout)
    if parsed["processed"] != records:
        raise RuntimeError(
            f"{dataset}: expected {records} processed records, got {parsed['processed']}"
        )
    return {
        "wall_seconds": wall_seconds,
        "internal_seconds": float(parsed["processing_seconds"]),
        "records_per_second": records / float(parsed["processing_seconds"]),
        "valid_records": int(parsed["valid"]),
        "malformed_records": int(parsed["malformed"]),
        "findings": int(parsed["findings"]),
    }


def ensure_dataset(generator: Path, path: Path, records: int,
                   seed: int, regenerate: bool) -> None:
    if path.exists() and not regenerate:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[generate] {records:,} records -> {path}", flush=True)
    completed = subprocess.run(
        [
            str(generator),
            "--records",
            str(records),
            "--seed",
            str(seed),
            "--output",
            str(path),
        ],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"dataset generation failed: {completed.stderr.strip()}")
    print(f"[generate] {completed.stdout.strip()}", flush=True)


def dataset_name(records: int) -> str:
    if records % 1_000_000 == 0:
        return f"logs_{records // 1_000_000}m.csv"
    return f"logs_{records // 1000}k.csv"


def aggregate(dataset: str,
              records: int,
              input_bytes: int,
              configuration: str,
              threads: int,
              parallel: bool,
              runs: list[dict[str, int | float]]) -> dict[str, object]:
    internal = [float(run["internal_seconds"]) for run in runs]
    wall = [float(run["wall_seconds"]) for run in runs]
    throughput = [float(run["records_per_second"]) for run in runs]
    return {
        "dataset": dataset,
        "records": records,
        "input_bytes": input_bytes,
        "configuration": configuration,
        "threads": threads,
        "parallel": parallel,
        "runs": len(runs),
        "median_wall_seconds": statistics.median(wall),
        "min_wall_seconds": min(wall),
        "max_wall_seconds": max(wall),
        "median_internal_seconds": statistics.median(internal),
        "min_internal_seconds": min(internal),
        "max_internal_seconds": max(internal),
        "median_records_per_second": statistics.median(throughput),
        "median_mib_per_second": (input_bytes / (1024 * 1024)) /
                                  statistics.median(internal),
        "valid_records": int(runs[-1]["valid_records"]),
        "malformed_records": int(runs[-1]["malformed_records"]),
        "findings": int(runs[-1]["findings"]),
    }


def apply_speedups(rows: list[dict[str, object]],
                   sequential_name: str = "sequential",
                   one_thread_name: str = "openmp-1") -> None:
    sequential = next(
        (row for row in rows if row["configuration"] == sequential_name), None
    )
    one_thread = next(
        (row for row in rows if row["configuration"] == one_thread_name), None
    )

    for row in rows:
        row_internal = float(row["median_internal_seconds"])
        if row["configuration"] == sequential_name:
            row["speedup_vs_sequential"] = 1.0
            row["efficiency_vs_sequential"] = 1.0
        elif sequential is not None:
            speedup = float(sequential["median_internal_seconds"]) / row_internal
            row["speedup_vs_sequential"] = speedup
            row["efficiency_vs_sequential"] = speedup / int(row["threads"])
        else:
            row["speedup_vs_sequential"] = None
            row["efficiency_vs_sequential"] = None

        if one_thread is not None and bool(row["parallel"]):
            speedup = float(one_thread["median_internal_seconds"]) / row_internal
            row["speedup_vs_one_thread"] = speedup
            row["efficiency_vs_one_thread"] = speedup / int(row["threads"])
        else:
            row["speedup_vs_one_thread"] = None
            row["efficiency_vs_one_thread"] = None


def optional_float(value: object, spec: str) -> str:
    if value is None:
        return "-"
    return format(float(value), spec)


def markdown_report(summary: list[dict[str, object]],
                    environment: str,
                    seed: int,
                    runs: int,
                    warmups: int) -> str:
    lines = [
        "# Phase 2 OpenMP parallel benchmark - measured results",
        "",
        "Generated by `scripts/benchmark_parallel.py`. Every number below is a",
        "real measurement from the machine described here, not an estimate.",
        "",
        "## Environment",
        "",
        "```text",
        environment.strip(),
        "```",
        "",
        "## Method",
        "",
        f"- Synthetic CSV datasets generated by `build/gen_dataset --seed {seed}`",
        "  with the documented 30-day span. Generation time is excluded.",
        f"- {warmups} untimed warm-up run per configuration and dataset, then",
        f"  {runs} measured runs. Configurations are interleaved run-by-run to",
        "  reduce drift within a dataset.",
        "- Internal time is the analyzer's own `processing_seconds`, covering",
        "  parsing and analysis but not process start-up or report formatting.",
        "- **End-to-end speedup** is the sequential median divided by the OpenMP",
        "  median. The sequential build uses buffered `ifstream` while the",
        "  OpenMP build uses `mmap`, so this ratio includes a different I/O path.",
        "- **Scaling speedup** is the OpenMP 1-thread median divided by the",
        "  OpenMP N-thread median. This uses the same parser and mmap path.",
        "- **Scaling efficiency** is scaling speedup divided by the number of",
        "  threads. The 1-thread row is exactly 1.000 by construction.",
        "- Min-max internal time shows run-to-run spread; the 100,000-record",
        "  dataset is short enough to be noticeably noisy.",
        "",
        "## Results",
        "",
    ]

    datasets: list[str] = []
    for row in summary:
        name = str(row["dataset"])
        if name not in datasets:
            datasets.append(name)

    for dataset in datasets:
        rows = [row for row in summary if row["dataset"] == dataset]
        records = int(rows[0]["records"])
        input_mib = int(rows[0]["input_bytes"]) / (1024 * 1024)
        lines.extend(
            [
                f"### {dataset} ({records:,} records, {input_mib:.1f} MiB)",
                "",
                "| Configuration | Threads | Internal median (s) | Internal min-max (s) | Wall median (s) | Throughput (records/s) | End-to-end vs seq | Scaling vs OMP-1 | Scaling efficiency |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for row in rows:
            internal_range = (
                f"{float(row['min_internal_seconds']):.3f}-"
                f"{float(row['max_internal_seconds']):.3f}"
            )
            lines.append(
                f"| {row['configuration']} | {row['threads']} | "
                f"{float(row['median_internal_seconds']):.3f} | "
                f"{internal_range} | "
                f"{float(row['median_wall_seconds']):.3f} | "
                f"{float(row['median_records_per_second']):,.0f} | "
                f"{optional_float(row['speedup_vs_sequential'], '.3f')} | "
                f"{optional_float(row['speedup_vs_one_thread'], '.3f')} | "
                f"{optional_float(row['efficiency_vs_one_thread'], '.3f')} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Correctness check",
            "",
            "Each configuration reported the same valid-record, malformed-record",
            "and finding counts as the sequential baseline. The full JSON, CSV",
            "and text reports are compared field-by-field by",
            "`tests/compare_parallel.py`; timing fields are the only values",
            "excluded from that comparison.",
            "",
            "## Observations",
            "",
            "The workload is dominated by branchy CSV/syslog parsing, string",
            "construction and per-IP state updates, so it is not a pure",
            "floating-point kernel. Speedup is expected to be below the ideal",
            "linear curve, especially on this 4-core / 8-thread laptop CPU.",
            "The scaling columns isolate parallel behaviour from the different",
            "sequential I/O path; the end-to-end columns show what a user",
            "actually observes when replacing the sequential binary.",
            "",
            "Absolute times are not portable across sessions on a shared WSL2",
            "host. Compare only rows measured in the same run, and use the",
            "scaling columns for efficiency claims.",
            "",
        ]
    )
    return "\n".join(lines)


def write_summary_csv(path: Path, summary: list[dict[str, object]]) -> None:
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=SUMMARY_FIELDS,
                                lineterminator="\n")
        writer.writeheader()
        for row in summary:
            writer.writerow({field: row[field] for field in SUMMARY_FIELDS})


def main(argv: list[str]) -> int:
    repo_default = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--records",
        default=",".join(str(value) for value in DEFAULT_SIZES),
        help="comma-separated record counts (default: 100000,1000000,5000000)",
    )
    parser.add_argument(
        "--threads",
        default=",".join(str(value) for value in DEFAULT_THREADS),
        help="comma-separated OpenMP thread counts (default: 1,2,4,8)",
    )
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--repo", type=Path, default=repo_default)
    parser.add_argument("--build-dir", type=Path, default=None)
    parser.add_argument("--datasets-dir", type=Path, default=None)
    parser.add_argument("--results-dir", type=Path, default=None)
    parser.add_argument("--regenerate", action="store_true")
    args = parser.parse_args(argv)

    if args.runs < 1:
        parser.error("--runs must be at least 1")
    if args.warmups < 0:
        parser.error("--warmups cannot be negative")

    try:
        sizes = [int(value) for value in args.records.split(",") if value.strip()]
        threads = [int(value) for value in args.threads.split(",") if value.strip()]
    except ValueError:
        parser.error("--records and --threads must contain integers")
    if not sizes or any(size <= 0 for size in sizes):
        parser.error("--records values must be positive")
    if not threads or any(value < 1 for value in threads):
        parser.error("--threads values must be positive")

    repo = args.repo.resolve()
    build_dir = (args.build_dir or repo / "build").resolve()
    datasets_dir = (args.datasets_dir or repo / "data" / "generated").resolve()
    results_dir = (args.results_dir or repo / "results").resolve()

    sequential = build_dir / "log_analyzer"
    parallel = build_dir / "log_analyzer_omp"
    generator = build_dir / "gen_dataset"
    for binary in (sequential, parallel, generator):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            print(f"error: missing executable {binary}; run `make` first",
                  file=sys.stderr)
            return 2

    results_dir.mkdir(parents=True, exist_ok=True)
    environment = environment_report(repo, build_dir)
    (results_dir / "phase2_environment.txt").write_text(environment)
    print(environment.strip(), flush=True)

    configurations = [("sequential", sequential, 1, False, [])]
    for thread_count in threads:
        configurations.append(
            (
                f"openmp-{thread_count}",
                parallel,
                thread_count,
                True,
                ["--threads", str(thread_count)],
            )
        )

    all_runs: list[dict[str, object]] = []
    summary: list[dict[str, object]] = []

    for records in sizes:
        name = dataset_name(records)
        dataset = datasets_dir / name
        ensure_dataset(generator, dataset, records, args.seed, args.regenerate)
        input_bytes = dataset.stat().st_size
        print(
            f"[dataset] {records:,} records, {input_bytes / (1024 * 1024):.1f} MiB: "
            f"{dataset}",
            flush=True,
        )

        measured_by_configuration: dict[str, list[dict[str, int | float]]] = {
            configuration: [] for configuration, _, _, _, _ in configurations
        }

        for warmup in range(1, args.warmups + 1):
            for configuration, binary, thread_count, is_parallel, extra in configurations:
                print(
                    f"[warmup {warmup}/{args.warmups}] {name} {configuration}",
                    flush=True,
                )
                observation = measure_once(binary, dataset, records, extra)
                all_runs.append(
                    {
                        "dataset": name,
                        "records": records,
                        "input_bytes": input_bytes,
                        "configuration": configuration,
                        "threads": thread_count,
                        "parallel": is_parallel,
                        "run": f"warmup-{warmup}",
                        **observation,
                    }
                )

        for run in range(1, args.runs + 1):
            ordered = (configurations if run % 2 == 1
                       else list(reversed(configurations)))
            for configuration, binary, thread_count, is_parallel, extra in ordered:
                observation = measure_once(binary, dataset, records, extra)
                measured_by_configuration[configuration].append(observation)
                all_runs.append(
                    {
                        "dataset": name,
                        "records": records,
                        "input_bytes": input_bytes,
                        "configuration": configuration,
                        "threads": thread_count,
                        "parallel": is_parallel,
                        "run": run,
                        **observation,
                    }
                )
                print(
                    f"[run {run}/{args.runs}] {name} {configuration}: "
                    f"wall={observation['wall_seconds']:.3f}s "
                    f"internal={observation['internal_seconds']:.3f}s "
                    f"throughput={observation['records_per_second']:,.0f} records/s",
                    flush=True,
                )

        dataset_rows: list[dict[str, object]] = []
        for configuration, _binary, thread_count, is_parallel, _extra in configurations:
            dataset_rows.append(
                aggregate(
                    name,
                    records,
                    input_bytes,
                    configuration,
                    thread_count,
                    is_parallel,
                    measured_by_configuration[configuration],
                )
            )
        apply_speedups(dataset_rows)
        for row in dataset_rows:
            print(
                f"[summary] {name} {row['configuration']}: "
                f"median internal={float(row['median_internal_seconds']):.3f}s, "
                f"vs-seq={optional_float(row['speedup_vs_sequential'], '.3f')}, "
                f"scaling={optional_float(row['speedup_vs_one_thread'], '.3f')}, "
                f"efficiency={optional_float(row['efficiency_vs_one_thread'], '.3f')}",
                flush=True,
            )

        reference = dataset_rows[0]
        for row in dataset_rows[1:]:
            for field in ("valid_records", "malformed_records", "findings"):
                if row[field] != reference[field]:
                    raise RuntimeError(
                        f"{name} {row['configuration']}: {field} differs from "
                        f"the sequential baseline"
                    )
        summary.extend(dataset_rows)

    payload = {
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "seed": args.seed,
        "runs": args.runs,
        "warmups": args.warmups,
        "environment": environment,
        "metric_definitions": {
            "speedup_vs_sequential": "sequential median / openmp median",
            "efficiency_vs_sequential": "speedup_vs_sequential / threads",
            "speedup_vs_one_thread": "openmp-1 median / openmp-N median",
            "efficiency_vs_one_thread": "speedup_vs_one_thread / threads",
        },
        "summary": summary,
        "runs_detail": all_runs,
    }
    (results_dir / "phase2_openmp.json").write_text(json.dumps(payload, indent=2) + "\n")
    write_summary_csv(results_dir / "phase2_openmp.csv", summary)
    (results_dir / "phase2_openmp.md").write_text(
        markdown_report(summary, environment, args.seed, args.runs, args.warmups)
    )
    print(f"\nwrote {results_dir / 'phase2_openmp.json'}", flush=True)
    print(f"wrote {results_dir / 'phase2_openmp.csv'}", flush=True)
    print(f"wrote {results_dir / 'phase2_openmp.md'}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
