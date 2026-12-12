#!/usr/bin/env python3
"""Benchmark pure MPI and MPI+OpenMP against sequential and OpenMP builds.

The campaign has three parts:

* strong scaling: fixed dataset, pure-MPI ranks 1, 2, 4 and 8, with same-session
  sequential and OpenMP reference rows;
* weak scaling: fixed records per rank (the dataset grows with the rank count)
  and every measured run is paired with an adjacent 1-rank reference run;
* hybrid trade-off: four and eight total workers split as ranks x threads.

All datasets are generated before timing.  Every configuration gets one untimed
warm-up, configurations are interleaved run-by-run, and reported values are
medians over the measured runs.  Rank processes are not bound to cores, so the
hybrid OpenMP threads are free to use the whole CPU.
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

DEFAULT_STRONG_SIZES = (100_000, 1_000_000, 5_000_000)
DEFAULT_WEAK_RECORDS_PER_RANK = 500_000
DEFAULT_RANKS = (1, 2, 4, 8)
DEFAULT_OPENMP_THREADS = (1, 4, 8)
DEFAULT_RUNS = 5
DEFAULT_WARMUPS = 1
DEFAULT_SEED = 426

SUMMARY_FIELDS = [
    "campaign",
    "dataset",
    "records",
    "input_bytes",
    "configuration",
    "kind",
    "ranks",
    "threads_per_rank",
    "total_workers",
    "runs",
    "median_wall_seconds",
    "min_wall_seconds",
    "max_wall_seconds",
    "median_internal_seconds",
    "min_internal_seconds",
    "max_internal_seconds",
    "median_records_per_second",
    "median_mib_per_second",
    "speedup_vs_sequential",
    "efficiency_vs_sequential",
    "speedup_vs_baseline",
    "efficiency_vs_baseline",
    "paired_weak_efficiency",
    "weak_efficiency",
    "valid_records",
    "malformed_records",
    "findings",
]


@dataclass(frozen=True)
class Configuration:
    name: str
    kind: str  # sequential | openmp | mpi | hybrid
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
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return "unavailable"


def memory_total() -> str:
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                return line.split(":", 1)[1].strip()
    return "unavailable"


def environment_report(repo: Path, build_dir: Path) -> str:
    lines = [
        f"captured_utc={dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}",
        f"platform={platform.platform()}",
        f"kernel={platform.release()}",
        f"distribution={capture(['lsb_release', '-ds'])}",
        f"cpu_model={cpu_model()}",
        f"logical_cpus={os.cpu_count()}",
        f"nproc={capture(['nproc'])}",
        f"memory_total={memory_total()}",
        f"loadavg={capture(['cat', '/proc/loadavg'])}",
        f"cpu_mhz_snapshot={snapshot_cpu_mhz()}",
        f"cpu_governor={snapshot_governor()}",
        "host_note=WSL2 shared host; absolute times vary with CPU frequency and contention",
        f"compiler={first_line(capture(['g++', '--version']))}",
        f"mpi_compiler={first_line(capture(['mpicxx', '--version']))}",
        f"mpi_implementation={first_line(capture(['mpichversion']))}",
        f"mpi_launcher={first_line(capture(['mpirun', '--version']))}",
        f"python={platform.python_version()}",
        f"repo={repo}",
        f"git_head={capture(['git', '-C', str(repo), 'rev-parse', 'HEAD'])}",
        f"git_dirty={'yes' if capture(['git', '-C', str(repo), 'status', '--porcelain']) else 'no'}",
        f"sequential_binary={build_dir / 'log_analyzer'}",
        f"openmp_binary={build_dir / 'log_analyzer_omp'}",
        f"mpi_binary={build_dir / 'log_analyzer_mpi'}",
        f"hybrid_binary={build_dir / 'log_analyzer_hybrid'}",
        "cxxflags=-O2 -std=c++17 -Wall -Wextra -Wpedantic",
        "openmp_flags=-fopenmp -DUSE_OPENMP",
        "mpi_flags=-DUSE_MPI",
        "hybrid_flags=-DUSE_MPI -fopenmp -DUSE_OPENMP",
        "mpi_launch=mpirun -n RANKS -bind-to none BINARY",
    ]
    return "\n".join(lines) + "\n"


def snapshot_cpu_mhz() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("cpu mhz"):
                return line.split(":", 1)[1].strip()
    return "unavailable"


def snapshot_governor() -> str:
    path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    return path.read_text().strip() if path.exists() else "unavailable"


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


def command_for(configuration: Configuration, dataset: Path) -> list[str]:
    if configuration.kind == "sequential":
        return [str(configuration.binary), str(dataset), "--quiet"]
    if configuration.kind == "openmp":
        return [
            str(configuration.binary),
            str(dataset),
            "--quiet",
            "--threads",
            str(configuration.threads),
        ]

    command = ["mpirun", "-n", str(configuration.ranks), "-bind-to", "none"]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # OpenMPI needs this; MPICH Hydra tolerates it as an unknown option only
        # on some builds, so keep it behind an environment switch instead.
        if os.environ.get("MPI_ALLOW_RUN_AS_ROOT") == "1":
            command.append("--allow-run-as-root")
    command.append(str(configuration.binary))
    command.append(str(dataset))
    command.append("--quiet")
    if configuration.kind == "hybrid":
        command.extend(["--threads", str(configuration.threads)])
    return command


def measure_once(configuration: Configuration, dataset: Path,
                 records: int) -> dict[str, int | float]:
    command = command_for(configuration, dataset)
    environment = dict(os.environ)
    environment["OMP_NUM_THREADS"] = str(configuration.threads)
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
            f"analyzer failed ({completed.returncode}): {' '.join(command)}\n"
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


def aggregate(campaign: str,
              dataset: str,
              records: int,
              input_bytes: int,
              configuration: Configuration,
              runs: list[dict[str, int | float]]) -> dict[str, object]:
    internal = [float(run["internal_seconds"]) for run in runs]
    wall = [float(run["wall_seconds"]) for run in runs]
    throughput = [float(run["records_per_second"]) for run in runs]
    median_internal = statistics.median(internal)
    paired = [
        float(run["weak_reference_seconds"]) / float(run["internal_seconds"])
        for run in runs
        if "weak_reference_seconds" in run
        and float(run["weak_reference_seconds"]) > 0
        and float(run["internal_seconds"]) > 0
    ]
    paired_weak = statistics.median(paired) if paired else None
    return {
        "campaign": campaign,
        "dataset": dataset,
        "records": records,
        "input_bytes": input_bytes,
        "configuration": configuration.name,
        "kind": configuration.kind,
        "ranks": configuration.ranks,
        "threads_per_rank": configuration.threads,
        "total_workers": configuration.total_workers,
        "runs": len(runs),
        "median_wall_seconds": statistics.median(wall),
        "min_wall_seconds": min(wall),
        "max_wall_seconds": max(wall),
        "median_internal_seconds": median_internal,
        "min_internal_seconds": min(internal),
        "max_internal_seconds": max(internal),
        "median_records_per_second": statistics.median(throughput),
        "median_mib_per_second": (input_bytes / (1024 * 1024)) / median_internal,
        "paired_weak_efficiency": paired_weak,
        "weak_efficiency": paired_weak,
        "valid_records": int(runs[-1]["valid_records"]),
        "malformed_records": int(runs[-1]["malformed_records"]),
        "findings": int(runs[-1]["findings"]),
    }


def apply_metrics(rows: list[dict[str, object]],
                  baseline_name: str | None) -> None:
    sequential = next(
        (row for row in rows if row["configuration"] == "sequential"), None
    )
    baseline = next(
        (row for row in rows if row["configuration"] == baseline_name), None
    )

    for row in rows:
        internal = float(row["median_internal_seconds"])
        if sequential is None:
            row["speedup_vs_sequential"] = None
            row["efficiency_vs_sequential"] = None
        elif row["configuration"] == "sequential":
            row["speedup_vs_sequential"] = 1.0
            row["efficiency_vs_sequential"] = 1.0
        else:
            speedup = float(sequential["median_internal_seconds"]) / internal
            row["speedup_vs_sequential"] = speedup
            row["efficiency_vs_sequential"] = speedup / int(row["total_workers"])

        if baseline is None:
            row["speedup_vs_baseline"] = None
            row["efficiency_vs_baseline"] = None
        elif row["configuration"] == baseline_name:
            row["speedup_vs_baseline"] = 1.0
            row["efficiency_vs_baseline"] = 1.0
        else:
            speedup = float(baseline["median_internal_seconds"]) / internal
            row["speedup_vs_baseline"] = speedup
            row["efficiency_vs_baseline"] = speedup / int(row["total_workers"])


def apply_weak_efficiency(rows: list[dict[str, object]],
                          campaign: str,
                          baseline_name: str | None) -> None:
    """Set weak efficiency against the 1-rank run on the first dataset.

    Weak scaling grows the dataset with the worker count, so the correct
    reference is the smallest-dataset 1-rank median, not the 1-rank row of
    each dataset.  Using the per-dataset baseline would merely reproduce
    strong-scaling efficiency.
    """
    campaign_rows = [row for row in rows if row["campaign"] == campaign]
    if not campaign_rows or baseline_name is None:
        return

    first_dataset = str(campaign_rows[0]["dataset"])
    baseline = next(
        (
            row
            for row in campaign_rows
            if row["dataset"] == first_dataset
            and row["configuration"] == baseline_name
        ),
        None,
    )
    if baseline is None:
        raise RuntimeError(
            f"{campaign}: missing {baseline_name} baseline for {first_dataset}"
        )

    baseline_seconds = float(baseline["median_internal_seconds"])
    for row in campaign_rows:
        if row.get("weak_efficiency") is not None:
            continue
        row["weak_efficiency"] = (
            baseline_seconds / float(row["median_internal_seconds"])
        )


def run_campaign(campaign: str,
                 dataset_specs: list[tuple[int, Path]],
                 configurations: list[Configuration],
                 baseline_name: str | None,
                 weak: bool,
                 seed: int,
                 runs: int,
                 warmups: int,
                 regenerate: bool,
                 generator: Path,
                 weak_reference: tuple[Configuration, Path, int] | None = None
                 ) -> tuple[list[dict[str, object]],
                                           list[dict[str, object]]]:
    summary: list[dict[str, object]] = []
    detail: list[dict[str, object]] = []

    for records, dataset in dataset_specs:
        ensure_dataset(generator, dataset, records, seed, regenerate)
        input_bytes = dataset.stat().st_size
        name = dataset.name
        print(
            f"[dataset] {campaign} {records:,} records, "
            f"{input_bytes / (1024 * 1024):.1f} MiB: {dataset}",
            flush=True,
        )

        measured: dict[str, list[dict[str, int | float]]] = {
            configuration.name: [] for configuration in configurations
        }

        for warmup in range(1, warmups + 1):
            for configuration in configurations:
                observation = measure_once(configuration, dataset, records)
                detail.append(
                    {
                        "campaign": campaign,
                        "dataset": name,
                        "records": records,
                        "configuration": configuration.name,
                        "kind": configuration.kind,
                        "ranks": configuration.ranks,
                        "threads_per_rank": configuration.threads,
                        "total_workers": configuration.total_workers,
                        "run": f"warmup-{warmup}",
                        **observation,
                    }
                )

        for run in range(1, runs + 1):
            ordered = (configurations if run % 2 == 1
                       else list(reversed(configurations)))
            for configuration in ordered:
                reference_config = weak_reference[0] if weak_reference else None
                reference_path = weak_reference[1] if weak_reference else None
                reference_records = weak_reference[2] if weak_reference else 0
                use_reference = (
                    reference_config is not None
                    and reference_path is not None
                    and not (
                        configuration.kind == reference_config.kind
                        and configuration.ranks == reference_config.ranks
                        and configuration.threads == reference_config.threads
                        and dataset == reference_path
                    )
                )
                reference_observation: dict[str, int | float] | None = None
                if use_reference:
                    if run % 2 == 1:
                        observation = measure_once(configuration, dataset, records)
                        reference_observation = measure_once(
                            reference_config, reference_path, reference_records
                        )
                    else:
                        reference_observation = measure_once(
                            reference_config, reference_path, reference_records
                        )
                        observation = measure_once(configuration, dataset, records)
                    observation["weak_reference_seconds"] = float(
                        reference_observation["internal_seconds"]
                    )
                else:
                    observation = measure_once(configuration, dataset, records)
                    observation["weak_reference_seconds"] = float(
                        observation["internal_seconds"]
                    )

                measured[configuration.name].append(observation)
                detail.append(
                    {
                        "campaign": campaign,
                        "dataset": name,
                        "records": records,
                        "configuration": configuration.name,
                        "kind": configuration.kind,
                        "ranks": configuration.ranks,
                        "threads_per_rank": configuration.threads,
                        "total_workers": configuration.total_workers,
                        "run": run,
                        **observation,
                    }
                )
                if reference_observation is not None:
                    detail.append(
                        {
                            "campaign": campaign + "-reference",
                            "dataset": reference_path.name,
                            "records": reference_records,
                            "configuration": reference_config.name,
                            "kind": reference_config.kind,
                            "ranks": reference_config.ranks,
                            "threads_per_rank": reference_config.threads,
                            "total_workers": reference_config.total_workers,
                            "run": run,
                            **reference_observation,
                        }
                    )
                print(
                    f"[run {run}/{runs}] {campaign} {name} "
                    f"{configuration.name}: "
                    f"wall={observation['wall_seconds']:.3f}s "
                    f"internal={observation['internal_seconds']:.3f}s "
                    f"throughput={observation['records_per_second']:,.0f} records/s",
                    flush=True,
                )

        rows: list[dict[str, object]] = []
        for configuration in configurations:
            rows.append(
                aggregate(
                    campaign,
                    name,
                    records,
                    input_bytes,
                    configuration,
                    measured[configuration.name],
                )
            )
        apply_metrics(rows, baseline_name)

        reference = next(
            (row for row in rows if row["configuration"] == "sequential"), rows[0]
        )
        for row in rows:
            for field in ("valid_records", "malformed_records", "findings"):
                if row[field] != reference[field]:
                    raise RuntimeError(
                        f"{campaign} {name} {row['configuration']}: {field} "
                        f"differs from the sequential baseline"
                    )

        for row in rows:
            print(
                f"[summary] {campaign} {name} {row['configuration']}: "
                f"internal={float(row['median_internal_seconds']):.3f}s, "
                f"vs-baseline={optional_float(row['speedup_vs_baseline'], '.3f')}, "
                f"efficiency={optional_float(row['efficiency_vs_baseline'], '.3f')}",
                flush=True,
            )
        summary.extend(rows)

    if weak:
        apply_weak_efficiency(summary, campaign, baseline_name)

    return summary, detail


def optional_float(value: object, spec: str) -> str:
    if value is None:
        return "-"
    return format(float(value), spec)


def markdown_table(rows: list[dict[str, object]], include_weak: bool = False) -> list[str]:
    if include_weak:
        header = (
            "| Configuration | Ranks x threads | Total workers | Internal median (s) "
            "| Wall median (s) | Throughput (records/s) | Weak efficiency |"
        )
        separator = "|---|---:|---:|---:|---:|---:|---:|"
    else:
        header = (
            "| Configuration | Ranks x threads | Total workers | Internal median (s) "
            "| Internal min-max (s) | Wall median (s) | Throughput (records/s) "
            "| vs 1-worker | Efficiency |"
        )
        separator = "|---|---:|---:|---:|---:|---:|---:|---:|---:|"

    lines = [header, separator]
    for row in rows:
        split = f"{row['ranks']}x{row['threads_per_rank']}"
        if include_weak:
            lines.append(
                f"| {row['configuration']} | {split} | {row['total_workers']} | "
                f"{float(row['median_internal_seconds']):.3f} | "
                f"{float(row['median_wall_seconds']):.3f} | "
                f"{float(row['median_records_per_second']):,.0f} | "
                f"{optional_float(row['weak_efficiency'], '.3f')} |"
            )
        else:
            internal_range = (
                f"{float(row['min_internal_seconds']):.3f}-"
                f"{float(row['max_internal_seconds']):.3f}"
            )
            lines.append(
                f"| {row['configuration']} | {split} | {row['total_workers']} | "
                f"{float(row['median_internal_seconds']):.3f} | "
                f"{internal_range} | "
                f"{float(row['median_wall_seconds']):.3f} | "
                f"{float(row['median_records_per_second']):,.0f} | "
                f"{optional_float(row['speedup_vs_baseline'], '.3f')} | "
                f"{optional_float(row['efficiency_vs_baseline'], '.3f')} |"
            )
    lines.append("")
    return lines


def markdown_report(strong: list[dict[str, object]],
                    weak: list[dict[str, object]],
                    weak_hybrid: list[dict[str, object]],
                    environment: str,
                    seed: int,
                    runs: int,
                    warmups: int,
                    weak_records_per_rank: int) -> str:
    lines = [
        "# Phase 3 MPI and hybrid benchmark - measured results",
        "",
        "Generated by `scripts/benchmark_mpi.py`. Every number below is a real",
        "measurement from the machine described here, not an estimate or a",
        "hand-adjusted value.",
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
        "  with the documented 30-day span. Generation is outside all timings.",
        f"- {warmups} untimed warm-up run per configuration and dataset, then",
        f"  {runs} measured runs.",
        "- Configurations are interleaved run-by-run (forward, then reversed) to",
        "  reduce drift within a dataset.",
        "- Rank processes are launched with `mpirun -n RANKS -bind-to none`, so",
        "  hybrid OpenMP threads are not pinned onto one core per rank.",
        "- Internal time is the analyzer's own `processing_seconds`. For MPI and",
        "  hybrid rows it includes rank planning, parsing, serialization, and",
        "  the reduction, but excludes MPI start-up and launcher overhead.",
        "- Wall time includes `mpirun` start-up and process teardown, so it is",
        "  the user-observed latency for a one-shot run.",
        "- **vs 1-worker** divides the same-session pure-MPI 1-rank or hybrid",
        "  1-rank x 2-thread median by the row median. **Efficiency** divides",
        "  that speedup by the total number of workers.",
        "- **Weak efficiency** is the median of per-run ratios of the paired",
        f"  1-rank reference time on the {weak_records_per_rank:,}-record dataset",
        f"  to the N-rank time at N x {weak_records_per_rank:,} records.",
        "  Reference runs alternate before/after each measured run to track",
        "  host-state drift.",
        "",
        "## Strong scaling (fixed problem size)",
        "",
    ]

    datasets: list[str] = []
    for row in strong:
        name = str(row["dataset"])
        if name not in datasets:
            datasets.append(name)
    for dataset in datasets:
        rows = [row for row in strong if row["dataset"] == dataset]
        records = int(rows[0]["records"])
        input_mib = int(rows[0]["input_bytes"]) / (1024 * 1024)
        lines.extend(
            [
                f"### {dataset} ({records:,} records, {input_mib:.1f} MiB)",
                "",
                *markdown_table(rows),
            ]
        )

    lines.extend(
        [
            "## Hybrid trade-off at fixed worker counts",
            "",
            "The 5,000,000-record rows below compare different rank x thread",
            "splits at the same total worker count. Pure MPI is `Rx1`, pure",
            "OpenMP is `1xT`; the hybrid rows use both levels.",
            "",
        ]
    )
    tradeoff = [
        row for row in strong
        if row["dataset"] == "logs_5m.csv"
        and int(row["total_workers"]) in (4, 8)
    ]
    for workers in (4, 8):
        rows = [row for row in tradeoff if int(row["total_workers"]) == workers]
        if not rows:
            continue
        rows.sort(key=lambda row: (str(row["kind"]), int(row["ranks"])))
        lines.extend(
            [
                f"### {workers} total workers",
                "",
                *markdown_table(rows),
            ]
        )

    lines.extend(
        [
            "## Weak scaling (fixed records per rank)",
            "",
            f"Each rank receives the same {weak_records_per_rank:,}-record",
            "workload, so the dataset and the ideal time both grow with the",
            "rank count. Weak efficiency compares each N-rank run with an",
            "adjacent 1-rank reference on the smallest dataset, so host-state",
            "drift affects both sides of the ratio. Perfect weak scaling keeps",
            "the efficiency at 1.000.",
            "",
            "### Pure MPI",
            "",
            *markdown_table(
                [
                    row for row in weak
                    if int(row["records"])
                    == int(row["ranks"]) * weak_records_per_rank
                ],
                include_weak=True,
            ),
            "### Hybrid MPI + OpenMP (2 threads per rank)",
            "",
            *markdown_table(
                [
                    row for row in weak_hybrid
                    if int(row["records"])
                    == int(row["ranks"]) * weak_records_per_rank
                ],
                include_weak=True,
            ),
            "## Correctness check",
            "",
            "Every configuration reported the same valid-record, malformed-record",
            "and finding counts as the sequential baseline. Full JSON, CSV and",
            "text reports are compared field-by-field by",
            "`tests/compare_mpi.py`; timing and phase metadata are the only",
            "values excluded from that comparison.",
            "",
            "## Observations",
            "",
            "- Pure MPI speedup is limited by the serial planning scan, the",
            "  serial final reduction on rank 0, and the shared memory bandwidth",
            "  of this 4-core / 8-thread laptop.",
            "- The hybrid rows expose the trade-off: more MPI ranks reduce",
            "  per-rank work and expose more independent processes, while more",
            "  OpenMP threads avoid inter-process serialization and message",
            "  copies but contend for the same physical cores.",
            "- Absolute times are not portable across sessions on a shared WSL2",
            "  host. Compare only rows measured in the same run, and use the",
            "  efficiency columns for scaling claims.",
            "",
        ]
    )
    return "\n".join(lines)


def write_summary_csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=SUMMARY_FIELDS,
                                lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field) for field in SUMMARY_FIELDS})


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_int_list(raw: str, label: str, parser: argparse.ArgumentParser) -> list[int]:
    try:
        values = [int(value) for value in raw.split(",") if value.strip()]
    except ValueError:
        parser.error(f"{label} must contain integers")
    if not values or any(value < 1 for value in values):
        parser.error(f"{label} values must be positive")
    return values


def main(argv: list[str]) -> int:
    repo_default = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--strong-records",
        default=",".join(str(value) for value in DEFAULT_STRONG_SIZES),
        help="comma-separated strong-scaling record counts",
    )
    parser.add_argument(
        "--ranks",
        default=",".join(str(value) for value in DEFAULT_RANKS),
        help="comma-separated pure-MPI rank counts",
    )
    parser.add_argument(
        "--openmp-threads",
        default=",".join(str(value) for value in DEFAULT_OPENMP_THREADS),
        help="comma-separated OpenMP reference thread counts",
    )
    parser.add_argument(
        "--weak-records-per-rank",
        type=int,
        default=DEFAULT_WEAK_RECORDS_PER_RANK,
    )
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument(
        "--campaigns",
        default="strong,weak,weak-hybrid",
        help="comma-separated campaigns: strong, weak, weak-hybrid",
    )
    parser.add_argument(
        "--base-results",
        type=Path,
        default=None,
        help="existing phase3_mpi.json to reuse when strong is not rerun",
    )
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
    if args.weak_records_per_rank < 1:
        parser.error("--weak-records-per-rank must be positive")

    campaigns = [item.strip() for item in args.campaigns.split(",") if item.strip()]
    allowed_campaigns = {"strong", "weak", "weak-hybrid"}
    unknown = sorted(set(campaigns) - allowed_campaigns)
    if not campaigns:
        parser.error("--campaigns must not be empty")
    if unknown:
        parser.error(
            f"unknown campaigns: {', '.join(unknown)}; "
            f"allowed: {', '.join(sorted(allowed_campaigns))}"
        )

    strong_sizes = parse_int_list(args.strong_records, "--strong-records", parser)
    ranks = parse_int_list(args.ranks, "--ranks", parser)
    openmp_threads = parse_int_list(args.openmp_threads, "--openmp-threads", parser)

    repo = args.repo.resolve()
    build_dir = (args.build_dir or repo / "build").resolve()
    datasets_dir = (args.datasets_dir or repo / "data" / "generated").resolve()
    results_dir = (args.results_dir or repo / "results").resolve()

    sequential = build_dir / "log_analyzer"
    openmp = build_dir / "log_analyzer_omp"
    mpi = build_dir / "log_analyzer_mpi"
    hybrid = build_dir / "log_analyzer_hybrid"
    generator = build_dir / "gen_dataset"
    for binary in (sequential, openmp, mpi, hybrid, generator):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            print(f"error: missing executable {binary}; run `make` first",
                  file=sys.stderr)
            return 2

    results_dir.mkdir(parents=True, exist_ok=True)
    environment = environment_report(repo, build_dir)
    (results_dir / "phase3_environment.txt").write_text(environment)
    print(environment.strip(), flush=True)

    base_configs = [
        Configuration("sequential", "sequential", sequential),
        *[
            Configuration(f"openmp-{threads}", "openmp", openmp,
                          threads=threads)
            for threads in openmp_threads
        ],
        *[
            Configuration(f"mpi-{rank_count}", "mpi", mpi,
                          ranks=rank_count)
            for rank_count in ranks
        ],
    ]
    hybrid_configs = [
        Configuration("hybrid-2x2", "hybrid", hybrid, ranks=2, threads=2),
        Configuration("hybrid-4x2", "hybrid", hybrid, ranks=4, threads=2),
        Configuration("hybrid-2x4", "hybrid", hybrid, ranks=2, threads=4),
    ]

    strong_configurations = base_configs + hybrid_configs
    strong_specs = [
        (records, datasets_dir / dataset_name(records))
        for records in strong_sizes
    ]

    all_summary: list[dict[str, object]] = []
    all_detail: list[dict[str, object]] = []
    used_datasets: set[Path] = set()
    strong_source: dict[str, object] | None = None
    strong: list[dict[str, object]] = []
    weak: list[dict[str, object]] = []
    weak_hybrid: list[dict[str, object]] = []

    if "strong" in campaigns:
        strong, strong_detail = run_campaign(
            "strong",
            strong_specs,
            strong_configurations,
            "mpi-1",
            False,
            args.seed,
            args.runs,
            args.warmups,
            args.regenerate,
            generator,
        )
        used_datasets.update(path for _, path in strong_specs)
        all_summary.extend(strong)
        all_detail.extend(strong_detail)
    else:
        base_path = (
            args.base_results
            or repo / "results" / "phase3_mpi.json"
        ).resolve()
        if not base_path.is_file():
            print(f"error: --base-results not found: {base_path}",
                  file=sys.stderr)
            return 2
        base = json.loads(base_path.read_text())
        strong = base.get("strong_scaling", [])
        if not strong:
            print(f"error: {base_path} has no strong_scaling rows",
                  file=sys.stderr)
            return 2
        all_summary.extend(strong)
        all_detail.extend(
            run
            for run in base.get("runs_detail", [])
            if run.get("campaign") == "strong"
        )
        strong_source = {
            "results": str(base_path),
            "generated_utc": base.get("generated_utc"),
            "environment": base.get("environment"),
        }
        used_datasets.update(
            datasets_dir / str(row["dataset"]) for row in strong
        )

    weak_reference_records = args.weak_records_per_rank
    weak_reference_path = datasets_dir / dataset_name(weak_reference_records)
    ensure_dataset(generator, weak_reference_path, weak_reference_records,
                   args.seed, args.regenerate)
    used_datasets.add(weak_reference_path)

    if "weak" in campaigns:
        weak_sizes = [
            args.weak_records_per_rank * rank_count for rank_count in ranks
        ]
        weak_specs = [
            (records, datasets_dir / dataset_name(records))
            for records in weak_sizes
        ]
        weak_configs = [
            Configuration(f"mpi-{rank_count}", "mpi", mpi, ranks=rank_count)
            for rank_count in ranks
        ]
        weak_reference = (
            Configuration("mpi-1-reference", "mpi", mpi, ranks=1),
            weak_reference_path,
            weak_reference_records,
        )
        weak, weak_detail = run_campaign(
            "weak",
            weak_specs,
            weak_configs,
            "mpi-1",
            True,
            args.seed,
            args.runs,
            args.warmups,
            args.regenerate,
            generator,
            weak_reference,
        )
        used_datasets.update(path for _, path in weak_specs)
        all_summary.extend(weak)
        all_detail.extend(weak_detail)

    if "weak-hybrid" in campaigns:
        hybrid_weak_ranks = [value for value in ranks if value <= 4]
        hybrid_weak_sizes = [
            args.weak_records_per_rank * rank_count
            for rank_count in hybrid_weak_ranks
        ]
        hybrid_weak_specs = [
            (records, datasets_dir / dataset_name(records))
            for records in hybrid_weak_sizes
        ]
        hybrid_weak_configs = [
            Configuration(f"hybrid-{rank_count}x2", "hybrid", hybrid,
                          ranks=rank_count, threads=2)
            for rank_count in hybrid_weak_ranks
        ]
        hybrid_weak_reference = (
            Configuration("hybrid-1x2-reference", "hybrid", hybrid,
                          ranks=1, threads=2),
            weak_reference_path,
            weak_reference_records,
        )
        weak_hybrid, weak_hybrid_detail = run_campaign(
            "weak-hybrid",
            hybrid_weak_specs,
            hybrid_weak_configs,
            "hybrid-1x2",
            True,
            args.seed,
            args.runs,
            args.warmups,
            args.regenerate,
            generator,
            hybrid_weak_reference,
        )
        used_datasets.update(path for _, path in hybrid_weak_specs)
        all_summary.extend(weak_hybrid)
        all_detail.extend(weak_hybrid_detail)

    checksums = [
        f"{sha256_file(path)}  {path.relative_to(repo)}"
        for path in sorted(used_datasets)
        if path.exists()
    ]
    (results_dir / "phase3_dataset_checksums.txt").write_text(
        "\n".join(checksums) + "\n"
    )

    payload = {
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "seed": args.seed,
        "runs": args.runs,
        "warmups": args.warmups,
        "weak_records_per_rank": args.weak_records_per_rank,
        "campaigns": campaigns,
        "environment": environment,
        "strong_source": strong_source,
        "method": {
            "strong_scaling": "fixed dataset, pure-MPI ranks 1..N with OpenMP reference rows",
            "weak_scaling": (
                "fixed records per rank; every measured rank count is paired "
                "with an adjacent 1-rank reference run on the 500K dataset"
            ),
            "baseline_strong": "same-session mpi-1 internal median",
            "baseline_weak": "paired mpi-1 reference on the 500K dataset",
            "baseline_weak_hybrid": (
                "paired hybrid-1x2 reference on the 500K dataset"
            ),
            "mpi_launch": "mpirun -n RANKS -bind-to none",
        },
        "strong_scaling": strong,
        "weak_scaling": weak,
        "weak_scaling_hybrid": weak_hybrid,
        "runs_detail": all_detail,
    }
    (results_dir / "phase3_mpi.json").write_text(
        json.dumps(payload, indent=2) + "\n"
    )
    write_summary_csv(results_dir / "phase3_mpi.csv", all_summary)
    (results_dir / "phase3_mpi.md").write_text(
        markdown_report(
            strong,
            weak,
            weak_hybrid,
            environment,
            args.seed,
            args.runs,
            args.warmups,
            args.weak_records_per_rank,
        )
    )

    print(f"\nwrote {results_dir / 'phase3_mpi.json'}", flush=True)
    print(f"wrote {results_dir / 'phase3_mpi.csv'}", flush=True)
    print(f"wrote {results_dir / 'phase3_mpi.md'}", flush=True)
    print(f"wrote {results_dir / 'phase3_dataset_checksums.txt'}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
