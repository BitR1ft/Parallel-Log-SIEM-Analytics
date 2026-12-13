#!/usr/bin/env python3
"""Same-session live demo for the final project.

The demo measures the sequential binary and the parallel binaries on one
machine, in one session, using the same input file.  It prints a table with
the median internal processing time and the speedup against the sequential
median.  Raw observations are written to results/phase4_demo_runs.csv and the
summary is written to results/phase4_demo.{json,csv,md}.

The internal time is the analyzer's own processing_seconds value.  It excludes
process start-up and report formatting, which makes the comparison focus on
parsing and analysis.  Wall time is also recorded for the user-observed view.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
RESULTS = ROOT / "results"
DEFAULT_SEED = 426
DEFAULT_RECORDS = 1_000_000
DEFAULT_RUNS = 3
DEFAULT_WARMUPS = 1
DEFAULT_CONFIGS = "sequential,openmp-2,openmp-4,openmp-8,mpi-2,mpi-4,mpi-8,hybrid-2x4"


@dataclass(frozen=True)
class Config:
    name: str
    kind: str
    binary: Path
    ranks: int = 1
    threads: int = 1

    @property
    def total_workers(self) -> int:
        return self.ranks * self.threads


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


def first_line(text: str) -> str:
    return text.splitlines()[0] if text and text != "unavailable" else text


def cpu_model() -> str:
    path = Path("/proc/cpuinfo")
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return "unavailable"


def memory_total() -> str:
    path = Path("/proc/meminfo")
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                return line.split(":", 1)[1].strip()
    return "unavailable"


def environment_report() -> dict[str, object]:
    return {
        "captured_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "platform": platform.platform(),
        "kernel": platform.release(),
        "distribution": capture(["bash", "-lc", "source /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\""]),
        "cpu_model": cpu_model(),
        "logical_cpus": os.cpu_count(),
        "nproc": capture(["nproc"]),
        "memory_total": memory_total(),
        "loadavg": capture(["cat", "/proc/loadavg"]),
        "compiler": first_line(capture(["g++", "--version"])),
        "mpi_compiler": first_line(capture(["mpicxx", "--version"])),
        "mpi_implementation": first_line(capture(["mpichversion"])),
        "mpi_launcher": first_line(capture(["mpirun", "--version"])),
        "python": platform.python_version(),
        "repo": str(ROOT),
        "git_head": capture(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "git_dirty": "yes" if capture(["git", "-C", str(ROOT), "status", "--porcelain"]) else "no",
        "host_note": "WSL2 shared host; compare only rows measured in this session",
    }


def config_from_name(name: str) -> Config:
    name = name.strip().lower()
    if name == "sequential" or name == "seq":
        return Config("sequential", "sequential", BUILD / "log_analyzer")
    if name.startswith("openmp-"):
        threads = int(name.split("-", 1)[1])
        if threads < 1:
            raise ValueError(f"invalid thread count in {name!r}")
        return Config(name, "openmp", BUILD / "log_analyzer_omp", threads=threads)
    if name.startswith("mpi-"):
        ranks = int(name.split("-", 1)[1])
        if ranks < 1:
            raise ValueError(f"invalid rank count in {name!r}")
        return Config(name, "mpi", BUILD / "log_analyzer_mpi", ranks=ranks)
    if name.startswith("hybrid-"):
        parts = name.split("-", 1)[1].split("x", 1)
        if len(parts) != 2:
            raise ValueError(f"hybrid name must be hybrid-RANKSxTHREADS, got {name!r}")
        ranks, threads = int(parts[0]), int(parts[1])
        if ranks < 1 or threads < 1:
            raise ValueError(f"invalid hybrid split in {name!r}")
        return Config(name, "hybrid", BUILD / "log_analyzer_hybrid", ranks=ranks, threads=threads)
    raise ValueError(f"unknown configuration {name!r}")


def command_for(config: Config, dataset: Path) -> list[str]:
    if config.kind == "sequential":
        return [str(config.binary), str(dataset), "--quiet"]
    if config.kind == "openmp":
        return [str(config.binary), str(dataset), "--quiet", "--threads", str(config.threads)]
    command = ["mpirun", "-n", str(config.ranks), "-bind-to", "none", str(config.binary), str(dataset), "--quiet"]
    if config.kind == "hybrid":
        command.extend(["--threads", str(config.threads)])
    return command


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


def measure_once(config: Config, dataset: Path, records: int) -> dict[str, int | float]:
    command = command_for(config, dataset)
    environment = dict(os.environ)
    environment["OMP_NUM_THREADS"] = str(config.threads)
    environment["OMP_DYNAMIC"] = "false"
    environment["OMP_PROC_BIND"] = "false"
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
    )
    wall_seconds = time.perf_counter() - started
    if completed.returncode != 0:
        raise RuntimeError(
            f"run failed ({completed.returncode}): {' '.join(command)}\n"
            f"{completed.stderr.strip()}"
        )
    parsed = parse_quiet_line(completed.stdout)
    if parsed["processed"] != records:
        raise RuntimeError(
            f"{dataset}: expected {records} processed records, got {parsed['processed']}"
        )
    internal_seconds = float(parsed["processing_seconds"])
    return {
        "wall_seconds": wall_seconds,
        "internal_seconds": internal_seconds,
        "records_per_second": records / internal_seconds,
        "valid_records": int(parsed["valid"]),
        "malformed_records": int(parsed["malformed"]),
        "findings": int(parsed["findings"]),
    }


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def dataset_name(records: int) -> str:
    if records % 1_000_000 == 0:
        return f"logs_{records // 1_000_000}m.csv"
    if records % 1_000 == 0:
        return f"logs_{records // 1_000}k.csv"
    return f"logs_{records}.csv"


def ensure_dataset(path: Path, records: int, seed: int, regenerate: bool) -> None:
    if path.exists() and not regenerate:
        return
    generator = BUILD / "gen_dataset"
    if not generator.exists():
        raise SystemExit(f"missing {generator}; run 'make -j4' first")
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[generate] {records:,} records -> {path}", flush=True)
    completed = subprocess.run(
        [str(generator), "--records", str(records), "--seed", str(seed), "--output", str(path)],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        raise SystemExit(f"dataset generation failed: {completed.stderr.strip()}")


def check_binaries(configs: list[Config]) -> None:
    missing = [str(config.binary) for config in configs if not config.binary.exists()]
    if missing:
        raise SystemExit(
            "missing binaries:\n  " + "\n  ".join(sorted(set(missing))) + "\nrun 'make -j4' first"
        )


def summarize(config: Config,
              records: int,
              input_bytes: int,
              runs: list[dict[str, int | float]],
              sequential_seconds: float) -> dict[str, object]:
    internal = [float(run["internal_seconds"]) for run in runs]
    wall = [float(run["wall_seconds"]) for run in runs]
    throughput = [float(run["records_per_second"]) for run in runs]
    median_internal = statistics.median(internal)
    speedup = sequential_seconds / median_internal if median_internal > 0 else 0.0
    return {
        "configuration": config.name,
        "kind": config.kind,
        "ranks": config.ranks,
        "threads_per_rank": config.threads,
        "total_workers": config.total_workers,
        "runs": len(runs),
        "median_internal_seconds": median_internal,
        "min_internal_seconds": min(internal),
        "max_internal_seconds": max(internal),
        "median_wall_seconds": statistics.median(wall),
        "median_records_per_second": statistics.median(throughput),
        "median_mib_per_second": (input_bytes / (1024 * 1024)) / median_internal,
        "speedup_vs_sequential": speedup,
        "efficiency_vs_sequential": speedup / config.total_workers,
        "valid_records": int(runs[-1]["valid_records"]),
        "malformed_records": int(runs[-1]["malformed_records"]),
        "findings": int(runs[-1]["findings"]),
    }


def write_outputs(payload: dict[str, object],
                  summary: list[dict[str, object]],
                  raw: list[dict[str, object]],
                  output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "phase4_demo.json").write_text(json.dumps(payload, indent=2) + "\n")

    summary_fields = [
        "configuration", "kind", "ranks", "threads_per_rank", "total_workers",
        "runs", "median_internal_seconds", "min_internal_seconds",
        "max_internal_seconds", "median_wall_seconds",
        "median_records_per_second", "median_mib_per_second",
        "speedup_vs_sequential", "efficiency_vs_sequential",
        "valid_records", "malformed_records", "findings",
    ]
    with (output_dir / "phase4_demo.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(summary)

    raw_fields = [
        "run", "configuration", "kind", "ranks", "threads_per_rank",
        "total_workers", "wall_seconds", "internal_seconds",
        "records_per_second", "valid_records", "malformed_records", "findings",
    ]
    with (output_dir / "phase4_demo_runs.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=raw_fields)
        writer.writeheader()
        writer.writerows(raw)

    dataset = payload["dataset"]
    environment = payload["environment"]
    lines = [
        "# Phase 4 same-session demo - measured results",
        "",
        "Generated by `scripts/demo_phase4.py`. Every number below is a real",
        "measurement from the machine described here.",
        "",
        "## Environment",
        "",
        "```text",
    ]
    for key, value in environment.items():
        lines.append(f"{key}={value}")
    lines.extend([
        "```",
        "",
        "## Method",
        "",
        f"- Dataset: `{dataset['name']}`, {dataset['records']:,} records, "
        f"{dataset['input_mib']:.1f} MiB, SHA-256 `{dataset['sha256']}`.",
        "- The sequential and parallel binaries run in the same session on the",
        "  same file. One untimed warm-up is followed by the stated number of",
        "  measured runs; the order is reversed on alternate runs.",
        "- Internal time is the analyzer's own `processing_seconds`. Speedup is",
        "  the sequential median divided by the configuration median.",
        "- `mpirun` uses `-bind-to none` so hybrid OpenMP threads are not pinned",
        "  to one core per rank.",
        "",
        "## Results",
        "",
        "| Configuration | Workers | Internal median (s) | Internal min-max (s) | "
        "Wall median (s) | Throughput (records/s) | Speedup vs seq | Efficiency |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for row in summary:
        lines.append(
            f"| {row['configuration']} | {row['total_workers']} | "
            f"{float(row['median_internal_seconds']):.3f} | "
            f"{float(row['min_internal_seconds']):.3f}-{float(row['max_internal_seconds']):.3f} | "
            f"{float(row['median_wall_seconds']):.3f} | "
            f"{float(row['median_records_per_second']):,.0f} | "
            f"{float(row['speedup_vs_sequential']):.3f} | "
            f"{float(row['efficiency_vs_sequential']):.3f} |"
        )
    lines.extend([
        "",
        "The all-configuration correctness check passed: every row reported the",
        "same valid, malformed and finding counts as the sequential row.",
        "",
        "Absolute times are specific to this WSL2 host and session. The speedup",
        "column is the value to use for the live demonstration.",
        "",
    ])
    (output_dir / "phase4_demo.md").write_text("\n".join(lines))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=int, default=DEFAULT_RECORDS,
                        help=f"records in the demo dataset (default: {DEFAULT_RECORDS:,})")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS,
                        help=f"measured runs per configuration (default: {DEFAULT_RUNS})")
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS,
                        help=f"untimed warm-up runs per configuration (default: {DEFAULT_WARMUPS})")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED,
                        help=f"generator seed (default: {DEFAULT_SEED})")
    parser.add_argument("--configs", default=DEFAULT_CONFIGS,
                        help=f"comma-separated configurations (default: {DEFAULT_CONFIGS})")
    parser.add_argument("--dataset", type=Path, default=None,
                        help="existing dataset path; generated when missing")
    parser.add_argument("--regenerate", action="store_true",
                        help="regenerate the dataset even when it already exists")
    parser.add_argument("--output-dir", type=Path, default=RESULTS,
                        help="output directory for the JSON/Markdown/CSV files")
    args = parser.parse_args(argv)

    if args.records < 1:
        parser.error("--records must be positive")
    if args.runs < 1:
        parser.error("--runs must be positive")
    if args.warmups < 0:
        parser.error("--warmups must not be negative")

    try:
        configs = [config_from_name(name) for name in args.configs.split(",") if name.strip()]
    except ValueError as error:
        parser.error(str(error))
    if not configs or configs[0].kind != "sequential":
        parser.error("the first configuration must be sequential")

    check_binaries(configs)
    dataset = args.dataset or (ROOT / "data" / "generated" / dataset_name(args.records))
    ensure_dataset(dataset, args.records, args.seed, args.regenerate)
    input_bytes = dataset.stat().st_size

    print(f"[dataset] {args.records:,} records, {input_bytes / (1024 * 1024):.1f} MiB: {dataset}", flush=True)
    print(f"[configs] {', '.join(config.name for config in configs)}", flush=True)

    raw: list[dict[str, object]] = []
    measured: dict[str, list[dict[str, int | float]]] = {config.name: [] for config in configs}

    for warmup in range(1, args.warmups + 1):
        for config in configs:
            observation = measure_once(config, dataset, args.records)
            print(
                f"[warmup {warmup}] {config.name}: "
                f"internal={observation['internal_seconds']:.3f}s",
                flush=True,
            )

    for run in range(1, args.runs + 1):
        ordered = configs if run % 2 == 1 else list(reversed(configs))
        for config in ordered:
            observation = measure_once(config, dataset, args.records)
            measured[config.name].append(observation)
            raw.append({
                "run": run,
                "configuration": config.name,
                "kind": config.kind,
                "ranks": config.ranks,
                "threads_per_rank": config.threads,
                "total_workers": config.total_workers,
                **observation,
            })
            print(
                f"[run {run}/{args.runs}] {config.name}: "
                f"internal={observation['internal_seconds']:.3f}s "
                f"wall={observation['wall_seconds']:.3f}s "
                f"throughput={observation['records_per_second']:,.0f} records/s",
                flush=True,
            )

    sequential_runs = measured[configs[0].name]
    sequential_seconds = statistics.median(
        [float(run["internal_seconds"]) for run in sequential_runs]
    )
    summary = [
        summarize(config, args.records, input_bytes, measured[config.name], sequential_seconds)
        for config in configs
    ]

    reference = summary[0]
    for row in summary:
        for field in ("valid_records", "malformed_records", "findings"):
            if row[field] != reference[field]:
                raise RuntimeError(
                    f"{row['configuration']}: {field} differs from sequential "
                    f"({row[field]} != {reference[field]})"
                )

    payload = {
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "method": {
            "runs": args.runs,
            "warmups": args.warmups,
            "seed": args.seed,
            "internal_time": "analyzer processing_seconds",
            "speedup": "sequential median / configuration median",
            "mpi_launch": "mpirun -n RANKS -bind-to none",
        },
        "environment": environment_report(),
        "dataset": {
            "name": dataset.name,
            "path": str(dataset),
            "records": args.records,
            "input_bytes": input_bytes,
            "input_mib": input_bytes / (1024 * 1024),
            "sha256": sha256(dataset),
        },
        "summary": summary,
        "runs": raw,
    }
    write_outputs(payload, summary, raw, args.output_dir)

    print("\nSame-session results")
    print(f"{'configuration':<16} {'workers':>7} {'internal(s)':>12} {'speedup':>8}")
    for row in summary:
        print(
            f"{str(row['configuration']):<16} {int(row['total_workers']):>7} "
            f"{float(row['median_internal_seconds']):>12.3f} "
            f"{float(row['speedup_vs_sequential']):>8.3f}"
        )
    print(f"\nwrote {args.output_dir / 'phase4_demo.json'}")
    print(f"wrote {args.output_dir / 'phase4_demo.md'}")
    print(f"wrote {args.output_dir / 'phase4_demo.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
