#!/usr/bin/env python3
"""Compare pure MPI and MPI+OpenMP builds against the sequential baseline.

Only timing and phase metadata are removed.  Every analytical value in the
JSON, CSV, and text reports must match the sequential build exactly.

The same boundary fixtures used by the OpenMP comparison are forced through
very small MPI chunks, so CSV quoted fields and syslog records crossing a
chunk edge are exercised by every rank count.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FIXTURES = ROOT / "tests" / "fixtures"
DATA = ROOT / "data"

DEFAULT_RANKS = (1, 2, 4)
DEFAULT_HYBRID = ((1, 4), (2, 2), (4, 2))
DEFAULT_BOUNDARY_CHUNKS = (1, 2, 4, 8)
DEFAULT_LARGE_CHUNKS = (64, 256)


def mpi_command(mpi_binary: Path, ranks: int, argv: list[str],
                extra_args: list[str]) -> list[str]:
    command = ["mpirun", "-n", str(ranks), "-bind-to", "none"]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        command.append("--allow-run-as-root")
    command.extend(extra_args)
    command.append(str(mpi_binary))
    command.extend(argv)
    return command


def run_report(mpi_binary: Path, ranks: int, path: Path, report_format: str,
               extra: list[str], extra_args: list[str]) -> str:
    command = mpi_command(
        mpi_binary,
        ranks,
        [
            str(path),
            "--format",
            report_format,
            "--reference-year",
            "2026",
            *extra,
        ],
        extra_args,
    )
    completed = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout: {completed.stdout}\nstderr: {completed.stderr}"
        )
    return completed.stdout


def run_sequential(sequential: Path, path: Path, report_format: str) -> str:
    command = [
        str(sequential),
        str(path),
        "--format",
        report_format,
        "--reference-year",
        "2026",
    ]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout: {completed.stdout}\nstderr: {completed.stderr}"
        )
    return completed.stdout


def json_payload(text: str) -> dict:
    payload = json.loads(text)
    payload.pop("timing", None)
    payload.pop("phase", None)
    return payload


def csv_payload(text: str) -> list[list[str]]:
    rows = list(csv.reader(text.splitlines()))
    return [row for row in rows if not row or row[0] != "timing"]


def text_payload(text: str) -> list[str]:
    lines = text.splitlines()
    return [
        line
        for line in lines
        if not line.startswith("Phase ")
        and "Processing time" not in line
        and "Throughput" not in line
    ]


def ensure_dataset(generator: Path, path: Path, records: int) -> None:
    if path.is_file():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        [
            str(generator),
            "--records",
            str(records),
            "--seed",
            "426",
            "--output",
            str(path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"dataset generation failed: {completed.stderr.strip()}"
        )


def compare_case(sequential: Path,
                 mpi_binary: Path,
                 path: Path,
                 ranks: int,
                 threads: int | None,
                 chunk_kb: int | None,
                 formats: bool,
                 extra_args: list[str]) -> int:
    extra: list[str] = []
    if threads is not None:
        extra.extend(["--threads", str(threads)])
    if chunk_kb is not None:
        extra.extend(["--chunk-kb", str(chunk_kb)])

    label = f"{path.name} ranks={ranks}"
    if threads is not None:
        label += f" threads={threads}"
    if chunk_kb is not None:
        label += f" chunk_kb={chunk_kb}"

    expected = json_payload(run_sequential(sequential, path, "json"))
    actual = json_payload(
        run_report(mpi_binary, ranks, path, "json", extra, extra_args)
    )
    if actual != expected:
        raise AssertionError(f"JSON mismatch: {label}")

    comparisons = 1
    if formats:
        for report_format, normalize in (
            ("csv", csv_payload),
            ("text", text_payload),
        ):
            expected_text = normalize(run_sequential(sequential, path, report_format))
            actual_text = normalize(
                run_report(mpi_binary, ranks, path, report_format, extra,
                           extra_args)
            )
            if actual_text != expected_text:
                raise AssertionError(
                    f"{report_format.upper()} mismatch: {label}"
                )
            comparisons += 1
    return comparisons


def parse_hybrid(values: str) -> list[tuple[int, int]]:
    pairs: list[tuple[int, int]] = []
    for item in values.split(","):
        item = item.strip()
        if not item:
            continue
        if "x" not in item:
            raise ValueError(f"invalid hybrid specifier: {item}")
        rank_text, thread_text = item.split("x", 1)
        ranks = int(rank_text)
        threads = int(thread_text)
        if ranks < 1 or threads < 1:
            raise ValueError(f"invalid hybrid specifier: {item}")
        pairs.append((ranks, threads))
    return pairs


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=ROOT / "build")
    parser.add_argument("--mpi-binary", type=Path,
                        default=ROOT / "build" / "log_analyzer_mpi")
    parser.add_argument("--hybrid-binary", type=Path,
                        default=ROOT / "build" / "log_analyzer_hybrid")
    parser.add_argument("--ranks", default=",".join(map(str, DEFAULT_RANKS)))
    parser.add_argument(
        "--hybrid",
        default=",".join(f"{r}x{t}" for r, t in DEFAULT_HYBRID),
        help="hybrid configurations as RANKSxTHREADS, comma separated",
    )
    parser.add_argument("--records", type=int, default=100_000)
    parser.add_argument("--mpi-extra-arg", action="append", default=[],
                        help="extra argument passed to mpirun (repeatable)")
    args = parser.parse_args(argv)

    sequential = (args.build_dir / "log_analyzer").resolve()
    generator = (args.build_dir / "gen_dataset").resolve()
    mpi_binary = args.mpi_binary.resolve()
    hybrid_binary = args.hybrid_binary.resolve()
    for binary in (sequential, generator, mpi_binary, hybrid_binary):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            print(f"error: missing executable {binary}; run `make` first",
                  file=sys.stderr)
            return 2

    ranks = [int(value) for value in args.ranks.split(",") if value.strip()]
    if not ranks or any(value < 1 for value in ranks):
        parser.error("--ranks must be a comma-separated list of positive integers")
    try:
        hybrid = parse_hybrid(args.hybrid)
    except ValueError as error:
        parser.error(str(error))

    dataset = ROOT / "data" / "generated" / f"logs_{args.records // 1000}k.csv"
    if args.records % 1_000_000 == 0:
        dataset = ROOT / "data" / "generated" / f"logs_{args.records // 1_000_000}m.csv"
    ensure_dataset(generator, dataset, args.records)

    cases: list[tuple[Path, tuple[int, ...]]] = []
    for path in sorted(FIXTURES.glob("*.csv")) + sorted(FIXTURES.glob("*.log")):
        cases.append((path, DEFAULT_BOUNDARY_CHUNKS))
    cases.append((DATA / "sample.csv", DEFAULT_BOUNDARY_CHUNKS))
    cases.append((DATA / "sample_syslog.log", DEFAULT_BOUNDARY_CHUNKS))
    cases.append((dataset, DEFAULT_LARGE_CHUNKS))

    comparisons = 0
    failures = 0
    max_ranks = max(ranks)
    for path, chunk_sizes in cases:
        if not path.is_file():
            continue
        for rank_count in ranks:
            formats = rank_count in (1, max_ranks)
            for chunk_kb in chunk_sizes:
                try:
                    comparisons += compare_case(
                        sequential, mpi_binary, path, rank_count, None,
                        chunk_kb, formats, args.mpi_extra_arg)
                except (AssertionError, RuntimeError) as error:
                    failures += 1
                    print(f"[FAIL] MPI {error}", file=sys.stderr)
        if not any(ranks):
            continue
        for rank_count, threads in hybrid:
            formats = (rank_count, threads) == hybrid[0]
            try:
                comparisons += compare_case(
                    sequential, hybrid_binary, path, rank_count, threads,
                    8, formats, args.mpi_extra_arg)
            except (AssertionError, RuntimeError) as error:
                failures += 1
                print(f"[FAIL] hybrid {error}", file=sys.stderr)
        print(f"[PASS] {path.relative_to(ROOT)}", flush=True)

    if failures:
        print(f"\n{comparisons} comparisons passed, {failures} failed",
              file=sys.stderr)
        return 1
    print(f"\n{comparisons} MPI/hybrid comparisons passed, 0 failed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (AssertionError, RuntimeError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        sys.exit(1)
