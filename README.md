# Parallel Log and SIEM Analytics Engine

CS426 Parallel and Distributed Computing, NCSA, Air University (Fall 2026).

A C++ tool that reads large CSV or syslog files, computes security statistics
and flags suspicious activity with five time-window rules. The plan is four
versions: sequential, OpenMP, MPI, and hybrid MPI + OpenMP, all producing the
same results so their speed can be compared fairly.

**Status:** Phase 1 (sequential baseline) and Phase 2 (OpenMP) are done. MPI
and hybrid MPI + OpenMP are next.

## Build and run

Needs Linux or WSL2, `g++` with C++17 and OpenMP support, `make` and Python
3.9+.

```bash
make -j4                                      # both binaries and gen_dataset
./build/log_analyzer data/sample.csv          # sequential text report
./build/log_analyzer_omp data/sample.csv --threads 8
./build/log_analyzer_omp data/sample_syslog.log --threads 4 --reference-year 2026
./build/log_analyzer_omp data/sample.csv --format json --output report.json
./build/log_analyzer_omp data/sample.csv --quiet --threads 8
```

For `data/sample.csv` you should see 29 records read, 26 valid, 3 malformed,
1 blank line, 10 unique source IPs and 3 findings in both builds.

The OpenMP binary adds:

- `--threads N` - worker threads (default: OpenMP runtime maximum).
- `--chunk-kb N` - target chunk size in KiB (default: automatic, roughly
  `threads * 8` chunks with a 256 KiB - 16 MiB clamp).

## Test

```bash
make verify               # make test + make compare
make test                 # 25 integration tests against both binaries
make compare              # side-by-side sequential vs OpenMP report comparison
make sanitize-test        # sequential with AddressSanitizer and UBSan
make sanitize-test-omp    # OpenMP with AddressSanitizer and UBSan
make tsan-test            # OpenMP with ThreadSanitizer
```

`tests/compare_parallel.py` checks the full JSON, CSV and text reports with
only timing fields removed, across thread counts and forced small chunk sizes.
See [docs/phase2_report.md](docs/phase2_report.md) for the correctness matrix.

## Benchmark

```bash
make benchmark          # Phase 1 baseline: 100k, 1M, 5M, 10M records, 5 runs
make benchmark-quick    # Phase 1: 100k and 1M, 3 runs
make benchmark-parallel # Phase 2: sequential vs OpenMP 1,2,4,8 threads
```

Datasets are generated with seed 426 by `build/gen_dataset` and are not
committed because they are large. Their SHA-256 checksums are in
`results/phase2_dataset_checksums.txt`; regenerating the 100,000-record dataset
produced a byte-identical file. Results are written to `results/`.

Phase 2 measured medians (5 runs after one warm-up, internal processing time):

| Records | Sequential (s) | OpenMP 2 (s) | OpenMP 4 (s) | OpenMP 8 (s) | 8-thread scaling |
|---:|---:|---:|---:|---:|---:|
| 100,000 | 0.316 | 0.216 | 0.199 | 0.145 | 1.85x |
| 1,000,000 | 2.713 | 1.785 | 1.228 | 0.967 | 2.77x |
| 5,000,000 | 12.676 | 7.765 | 5.315 | 3.752 | 3.38x |

Two baselines are reported:

- **End-to-end speedup** uses the sequential binary. The sequential build reads
  with buffered `ifstream`, the OpenMP build uses `mmap`, so this ratio mixes
  in a different I/O path.
- **Scaling speedup and efficiency** use OpenMP 1-thread as the baseline, which
  is the same parser and `mmap` path. The 1-thread row is exactly 1.000 by
  construction. On 5,000,000 records the scaling efficiency is 0.82 at 2
  threads, 0.60 at 4 threads and 0.42 at 8 threads.

The host has 4 physical cores / 8 logical CPUs, and parsing is branchy and
allocation-heavy, so the observed scaling is below ideal. Full tables,
chunk-size experiments and discussion are in
[docs/phase2_report.md](docs/phase2_report.md) and `results/phase2_openmp.md`.

### Cross-phase baseline note

The Phase 1 and Phase 2 files were captured on different days on a shared WSL2
host and differ by about 2x in absolute time. Rebuilding the `phase1` tag
and measuring it against the current sequential binary in one session
gives ratios of 1.020, 1.011 and 0.988 at 100K, 1M and 5M records. The code did
not become 2x faster; the host was in a different performance state. Only
same-session ratios are used for speedup claims. Reproduce with:

```bash
make phase1-worktree    # build Phase 1 in /tmp/phase1-worktree
make recheck-baseline   # measure both in one session
```

Evidence is in `results/phase1_vs_phase2_recheck.{json,md}`.


Phase 1 baseline results remain in `results/phase1_baseline.*`:

| Records | Median time (s) | Throughput (records/s) | Findings |
|---:|---:|---:|---:|
| 100,000 | 0.543 | 184,069 | 2,018 |
| 1,000,000 | 5.393 | 185,412 | 2,018 |
| 5,000,000 | 27.225 | 183,655 | 2,575 |
| 10,000,000 | 56.055 | 178,395 | 2,063 |

## Parallel design

- The input is mapped read-only with `mmap` and split into contiguous byte
  ranges. CSV boundaries advance to the next newline outside a quoted field;
  syslog boundaries advance to the next newline.
- The CSV header is parsed once and its column mapping is shared read-only.
- Each chunk is parsed into a private `Analyzer` with
  `#pragma omp parallel for schedule(dynamic, 1)`.
- Partial analyzers are merged in file order; per-IP timestamp vectors and
  error-minute buckets are combined before the detection rules run once.
- The parser internals are shared with Phase 1 through
  `include/log_analyzer/parser_internal.hpp`, so the sequential and parallel
  builds cannot drift apart semantically.

## Input

- **CSV:** `timestamp,source_ip,event_type,severity,user,message,resource,status`.
  Only timestamp, event type and severity are required. Columns can be
  reordered, quoted fields and embedded newlines work, and a file without a
  header uses the order above.
- **Syslog:** a subset of RFC 5424 and RFC 3164. RFC 3164 has no year, so
  `--reference-year` supplies it.
- Bad records are counted and skipped, not fatal. Timestamps are converted to UTC.

## Detection rules

| Rule | Default |
|---|---|
| Repeated failed logins | more than 5 per IP in 300 s |
| High event rate | more than 100 events per IP in 60 s |
| Error spike | at least 10 errors/min and 2x the previous 5-minute average |
| Restricted resources | more than 3 attempts per IP and prefix in 300 s (`/admin`, `/root`, `/etc/shadow`, `/wp-admin`) |
| Non-working hours | at least 5 events per IP outside Mon-Fri 08:00-18:00 UTC |

Every threshold can be changed from the command line (see
`./build/log_analyzer_omp --help`). Findings are leads for review, not proof of
an attack.

## Layout

```text
include/log_analyzer/   headers, including parser_internal.hpp and parallel.hpp
src/                    parsers, analyzer, reports, CLI, main, parallel.cpp
tools/gen_dataset.cpp   dataset generator
tests/                  run_tests.py, compare_parallel.py and fixtures/
scripts/benchmark.py    Phase 1 benchmark harness
scripts/benchmark_parallel.py  Phase 2 OpenMP benchmark harness
scripts/recheck_phase1_baseline.py  same-session Phase 1 vs Phase 2 check
scripts/recompute_parallel_metrics.py  re-aggregate stored per-run metrics
scripts/package.py      clean submission ZIP (excludes build/ and generated data)
data/                   sample inputs; generated datasets are ignored
docs/design.md          design notes and parallel plan
docs/phase2_report.md   Phase 2 implementation, correctness and performance report
results/                benchmark output
```

## Submission packaging

```bash
make package            # ../Parallel-Log-SIEM-Analytics-submission.zip
```

The archive includes the Git history and excludes `build/`, `data/generated/`,
Python caches, object files and temporary results. `scripts/package.py
--no-git` omits the history if the course does not want it in the archive.


## Limitations

- OpenMP is implemented; MPI and hybrid MPI + OpenMP are still to come.
- The CSV boundary scan and final merge/finalisation are serial.
- Per-IP timestamps are kept in memory, so memory grows with input size.
- Event classification is keyword-based and header detection is heuristic.
- Syslog support is a subset, and working hours are UTC only.
- Benchmarks come from a shared WSL2 laptop, not an isolated machine.

## Team

Muhammad Adeel Haider, Wazeema Eeman, Sohaib Shehzad
