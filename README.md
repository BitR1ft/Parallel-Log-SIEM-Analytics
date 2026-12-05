# Parallel Log and SIEM Analytics Engine

CS426 Parallel and Distributed Computing, NCSA, Air University (Fall 2026).

A C++ tool that reads large CSV or syslog files, computes security statistics
and flags suspicious activity with five time-window rules. The plan is four
versions: sequential, OpenMP, MPI, and hybrid MPI + OpenMP, all producing the
same results so their speed can be compared fairly.

**Status:** Phase 1 (sequential baseline) is done. The OpenMP, MPI and hybrid
versions are next.

## Build and run

Needs Linux or WSL2, `g++` with C++17, `make` and Python 3.9+.

```bash
make -j4                                   # builds build/log_analyzer and build/gen_dataset
./build/log_analyzer data/sample.csv       # text report
./build/log_analyzer data/sample_syslog.log --reference-year 2026
./build/log_analyzer data/sample.csv --format json --output report.json
./build/log_analyzer data/sample.csv --quiet   # one-line summary with timing
```

For `data/sample.csv` you should see 29 records read, 26 valid, 3 malformed,
1 blank line, 10 unique source IPs and 3 findings.

## Test

```bash
make test             # 25 integration tests, expect "25 passed, 0 failed"
make sanitize-test    # same tests with AddressSanitizer and UBSan
```

## Benchmark

```bash
make benchmark          # 100k, 1M, 5M, 10M records, 5 runs each
make benchmark-quick    # 100k and 1M, 3 runs each
```

Datasets are generated with seed 426 by `build/gen_dataset` and are not
committed because they are large. Results are written to `results/`.

| Records | Median time (s) | Throughput (records/s) | Findings |
|---:|---:|---:|---:|
| 100,000 | 0.543 | 184,069 | 2,018 |
| 1,000,000 | 5.393 | 185,412 | 2,018 |
| 5,000,000 | 27.225 | 183,655 | 2,575 |
| 10,000,000 | 56.055 | 178,395 | 2,063 |

Median of 5 runs after one warm-up, internal processing time, on a WSL2 laptop
(Ryzen 5 PRO 3500U). Full details are in [docs/design.md](docs/design.md).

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
`./build/log_analyzer --help`). Findings are leads for review, not proof of an
attack.

## Layout

```text
include/log_analyzer/   headers
src/                    parsers, analyzer, reports, CLI, main
tools/gen_dataset.cpp   dataset generator
tests/                  run_tests.py and fixtures/
scripts/benchmark.py    benchmark harness
data/                   sample inputs
docs/design.md          design notes and parallel plan
results/                benchmark output
```

## Limitations

- Single-threaded, so no speedup yet.
- Per-IP timestamps are kept in memory, so memory grows with input size.
- Event classification is keyword-based and header detection is heuristic.
- Syslog support is a subset, and working hours are UTC only.
- Benchmarks come from a shared laptop, not an isolated machine.

## Team

Muhammad Adeel Haider, Wazeema Eeman, Sohaib Shehzad