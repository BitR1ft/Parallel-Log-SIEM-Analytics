#!/usr/bin/env python3
"""Compare the OpenMP build against the sequential baseline.

The comparison removes only timing fields, so every analytical value in the
JSON, CSV and text reports must match exactly.  Boundary fixtures are forced
through very small chunks to exercise CSV quote handling and syslog record
splits at chunk edges.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FIXTURES = ROOT / "tests" / "fixtures"
DATA = ROOT / "data"

DEFAULT_THREADS = (1, 2, 4, 8)
DEFAULT_BOUNDARY_CHUNKS = (1, 2, 4, 8)
DEFAULT_LARGE_CHUNKS = (64, 256)


def run_report(binary: Path, path: Path, report_format: str,
               extra: list[str]) -> str:
    command = [
        str(binary),
        str(path),
        "--format",
        report_format,
        "--reference-year",
        "2026",
        *extra,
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


def json_payload(binary: Path, path: Path, extra: list[str]) -> dict:
    payload = json.loads(run_report(binary, path, "json", extra))
    payload.pop("timing", None)
    return payload


def csv_payload(binary: Path, path: Path, extra: list[str]) -> list[list[str]]:
    rows = list(csv.reader(run_report(binary, path, "csv", extra).splitlines()))
    return [row for row in rows if not row or row[0] != "timing"]


def text_payload(binary: Path, path: Path, extra: list[str]) -> list[str]:
    lines = run_report(binary, path, "text", extra).splitlines()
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


def compare_json(sequential: Path, parallel: Path, path: Path,
                 threads: int, chunk_kb: int | None) -> None:
    extra = ["--threads", str(threads)]
    if chunk_kb is not None:
        extra.extend(["--chunk-kb", str(chunk_kb)])
    expected = json_payload(sequential, path, [])
    actual = json_payload(parallel, path, extra)
    if actual != expected:
        raise AssertionError(
            f"JSON mismatch: {path.name} threads={threads} chunk_kb={chunk_kb}"
        )


def compare_other_formats(sequential: Path, parallel: Path, path: Path,
                          threads: int) -> None:
    extra = ["--threads", str(threads)]
    if csv_payload(sequential, path, []) != csv_payload(parallel, path, extra):
        raise AssertionError(
            f"CSV mismatch: {path.name} threads={threads}"
        )
    if text_payload(sequential, path, []) != text_payload(parallel, path, extra):
        raise AssertionError(
            f"text mismatch: {path.name} threads={threads}"
        )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=ROOT / "build")
    parser.add_argument("--threads", default=",".join(map(str, DEFAULT_THREADS)))
    parser.add_argument("--records", type=int, default=100_000)
    args = parser.parse_args(argv)

    sequential = (args.build_dir / "log_analyzer").resolve()
    parallel = (args.build_dir / "log_analyzer_omp").resolve()
    generator = (args.build_dir / "gen_dataset").resolve()
    for binary in (sequential, parallel, generator):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            print(f"error: missing executable {binary}; run `make` first",
                  file=sys.stderr)
            return 2

    threads = [int(value) for value in args.threads.split(",") if value.strip()]
    if not threads or any(value < 1 for value in threads):
        parser.error("--threads must be a comma-separated list of positive integers")

    dataset = ROOT / "data" / "generated" / f"logs_{args.records // 1000}k.csv"
    if args.records % 1_000_000 == 0:
        dataset = ROOT / "data" / "generated" / f"logs_{args.records // 1_000_000}m.csv"
    ensure_dataset(generator, dataset, args.records)

    cases: list[tuple[Path, tuple[int, ...], tuple[int, ...] | None]] = []
    for path in sorted(FIXTURES.glob("*.csv")) + sorted(FIXTURES.glob("*.log")):
        cases.append((path, DEFAULT_BOUNDARY_CHUNKS, DEFAULT_BOUNDARY_CHUNKS))
    cases.append((DATA / "sample.csv", DEFAULT_BOUNDARY_CHUNKS, None))
    cases.append((DATA / "sample_syslog.log", DEFAULT_BOUNDARY_CHUNKS, None))
    cases.append((dataset, DEFAULT_LARGE_CHUNKS, None))

    comparisons = 0
    for path, chunk_sizes, chunk_override in cases:
        if not path.is_file():
            continue
        for thread_count in threads:
            if chunk_override is not None:
                for chunk_kb in chunk_sizes:
                    compare_json(sequential, parallel, path, thread_count, chunk_kb)
                    comparisons += 1
            else:
                compare_json(sequential, parallel, path, thread_count, None)
                comparisons += 1
        for thread_count in (1, max(threads)):
            compare_other_formats(sequential, parallel, path, thread_count)
            comparisons += 2
        print(f"[PASS] {path.relative_to(ROOT)}", flush=True)

    print(f"\n{comparisons} parallel comparisons passed, 0 failed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (AssertionError, RuntimeError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        sys.exit(1)
