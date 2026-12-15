# Parallel Log and SIEM Analytics Engine

CS426 Parallel and Distributed Computing, NCSA, Air University (Fall 2026).

A C++ tool that reads large CSV or syslog files, computes security statistics
and flags suspicious activity with five time-window rules. The plan is four
versions: sequential, OpenMP, MPI, and hybrid MPI + OpenMP, all producing the
same results so their speed can be compared fairly.

**Status:** All four phases are complete. Each phase is a tagged release with
four commits, and every tag can be built and tested on its own:

| Tag | Contents |
|---|---|
| `phase1` | Sequential analyzer, parsers, rules, reports, tests and baseline benchmark |
| `phase2` | OpenMP chunked implementation, boundary tests and scaling benchmark |
| `phase3` | Shared chunk planner, MPI and hybrid MPI + OpenMP implementations |
| `phase4-final` | Same-session demo, final report and PDF, runbook, viva notes and release checks |

The final report is [docs/final_report.pdf](docs/final_report.pdf). Per-phase
commands are in [docs/RUNBOOK.md](docs/RUNBOOK.md), and the viva preparation
notes are in [docs/viva_notes.md](docs/viva_notes.md).

An optional browser dashboard in [gui/](gui/) and
[scripts/gui.py](scripts/gui.py) wraps the finished binaries in a local,
light-themed interface. It is a presentation layer added after the
`phase4-final` tag; it does not change the analyzer, the four-commit phase
history or any measured result. See [docs/GUI.md](docs/GUI.md) for the design,
routes and test coverage.

## Dashboard

No browser framework, CDN or Python package is required. The stdlib server
binds to loopback, executes the same binaries used by the tests, and deletes
each upload as soon as the run finishes.

```bash
make gui        # build if needed, then open http://127.0.0.1:8765
python3 scripts/gui.py --port 9000          # choose a port
python3 scripts/gui.py --no-browser --port 8765
```

The Analyze view runs sequential, OpenMP, MPI or hybrid on a built-in sample or
a `.csv`, `.log`, `.txt` upload (256 MB default limit), with rule toggles for
the five detections. The Performance view reads the committed
`results/phase4_demo.json` and shows the measured 5M-record medians and the
3.10x peak speedup. The Detection rules view documents the five time windows.
Every number comes from the analyzer's JSON report or the committed demo file;
nothing in the interface is fabricated.

The dashboard requires the binaries from `make -j4`; MPI and hybrid also need
`mpirun`. The server binds only to `127.0.0.1` by default. Use
`--max-upload-mb` to change the upload limit and `--verbose` to log requests.
Tests drive the HTTP API and real binaries with `make test-gui`.

## Build and run

Needs Linux or WSL2, `g++` with C++17 and OpenMP support, an MPI implementation
(`mpicxx` and `mpirun`; tested with MPICH 4.3.2), `make` and Python 3.9+.

```bash
make -j4                                      # four binaries and gen_dataset
./build/log_analyzer data/sample.csv          # sequential text report
./build/log_analyzer_omp data/sample.csv --threads 8
./build/log_analyzer_omp data/sample_syslog.log --threads 4 --reference-year 2026
mpirun -n 4 -bind-to none ./build/log_analyzer_mpi data/sample.csv --format json
OMP_NUM_THREADS=2 mpirun -n 4 -bind-to none ./build/log_analyzer_hybrid data/sample.csv \
    --threads 2 --quiet
./build/log_analyzer_omp data/sample.csv --format json --output report.json
./build/log_analyzer_omp data/sample.csv --quiet --threads 8
```

For `data/sample.csv` you should see 29 records read, 26 valid, 3 malformed,
1 blank line, 10 unique source IPs and 3 findings in every build.

The OpenMP binary adds:

- `--threads N` - worker threads (default: OpenMP runtime maximum).
- `--chunk-kb N` - target chunk size in KiB (default: automatic, roughly
  `threads * 8` chunks with a 256 KiB - 16 MiB clamp).

The MPI binaries accept the same input and report options. Pure MPI
(`log_analyzer_mpi`) uses one process per rank; the hybrid binary
(`log_analyzer_hybrid`) also accepts `--threads N` for OpenMP workers inside
each rank. Both partition the file into contiguous chunks, with four chunks per
rank by default (eight per rank in the hybrid build). `mpirun -n 1` is a valid
serial-through-MPI check. Use `-bind-to none` when the hybrid build runs, so
its OpenMP threads are not pinned to one core per rank.

## Phase 4 demonstration

The final demonstration runs the sequential binary and the parallel binaries
on the same file, in the same session, and checks that every build reports the
same valid, malformed and finding counts:

```bash
make demo        # 5,000,000 records, 3 measured runs, one warm-up
make demo-quick  # 1,000,000 records, 1 run, for a short rehearsal
```

`make demo` defaults to `sequential,openmp-2,openmp-4,openmp-8,mpi-2,mpi-4,mpi-8,hybrid-2x4`.
It writes `results/phase4_demo.{json,csv,md}` and the per-run file
`results/phase4_demo_runs.csv`. The measured 5M result was:

| Configuration | Workers | Median internal (s) | Speedup vs seq |
|---|---:|---:|---:|
| sequential | 1 | 21.632 | 1.000 |
| openmp-2 | 2 | 11.265 | 1.920 |
| openmp-4 | 4 | 7.718 | 2.803 |
| openmp-8 | 8 | 11.944 | 1.811 |
| mpi-2 | 2 | 15.136 | 1.429 |
| mpi-4 | 4 | 8.897 | 2.432 |
| mpi-8 | 8 | 7.427 | 2.913 |
| hybrid-2x4 | 8 | 6.980 | 3.099 |

The speedup column is the number to quote in the viva. Absolute times move
between sessions on this shared WSL2 host, and the openmp-8 row is slower than
openmp-4 in this particular session because of host noise and SMT sharing. The
JSON keeps every run and the min-max range; no run was discarded.

To rebuild the report (requires TeX Live with `pdflatex`, TikZ and pgfplots):

```bash
make report       # regenerate the demo table/chart from JSON, then build the PDF
make report-clean # remove LaTeX intermediate files
```

## Test

```bash
make verify               # test + compare + MPI/hybrid tests and comparison
make test                 # 25 integration tests against both local binaries
make test-gui             # 16 HTTP/API tests for the local dashboard
make test-mpi             # 25 tests through mpirun (default 2 ranks)
make test-hybrid          # 25 tests for MPI + OpenMP (2 ranks x 2 threads)
make compare              # side-by-side sequential vs OpenMP reports
make compare-mpi          # sequential vs MPI and hybrid, ranks 1/2/4/8
make sanitize-test        # sequential with AddressSanitizer and UBSan
make sanitize-test-omp    # OpenMP with AddressSanitizer and UBSan
make sanitize-test-mpi    # pure MPI with AddressSanitizer and UBSan
make sanitize-test-hybrid # hybrid with AddressSanitizer and UBSan
make tsan-test            # OpenMP with ThreadSanitizer
```

`tests/compare_parallel.py` checks the full JSON, CSV and text reports with
only timing fields removed, across thread counts and forced small chunk sizes.
`tests/compare_mpi.py` does the same for every MPI rank count and hybrid
rank x thread split, including the boundary fixtures. See
[docs/phase2_report.md](docs/phase2_report.md) and
[docs/phase3_report.md](docs/phase3_report.md) for the correctness matrices.

At the `phase4-final` tag, a clean checkout passes 25/25 sequential tests, 25/25
OpenMP tests, 284/284 OpenMP comparisons, 25/25 MPI tests, 592/592 MPI/hybrid
comparisons and 25/25 hybrid tests. The captured output is in
`results/phase4_verification.txt`.

## Phase releases

Every tag has exactly four commits and is independently testable. From a clean
clone:

```bash
git checkout phase1
make -j4 && make test                 # 25 sequential tests

git checkout phase2
make -j4 && make verify               # 25 seq + 25 OpenMP + 284 comparisons

git checkout phase3
make -j4 && make verify               # adds 25 MPI + 592 comparisons + 25 hybrid

git checkout phase4-final
make -j4 && make verify               # same suite, final release
make demo && make report
```

`make phase1-worktree` and `make recheck-baseline` are optional; they rebuild
the `phase1` tag and measure it against the current sequential binary in one
session. They are only needed to reproduce the cross-phase baseline note below.

## Benchmark

```bash
make benchmark          # Phase 1: 100k, 1M, 5M, 10M records; 5 runs
make benchmark-quick    # Phase 1: 100k and 1M; 3 runs
make benchmark-parallel # Phase 2: 100K, 1M, 5M; threads 1,2,4,8; 5 runs
make benchmark-mpi      # Phase 3: strong, weak and hybrid campaigns
make recompute-parallel # re-aggregate stored Phase 2 runs without rerunning
make recompute-mpi      # re-aggregate stored Phase 3 weak metrics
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

### Phase 3 measured results

Phase 3 was measured on 11-12 December 2026 in a later and slower host state
than the Phase 2 table; the sequential 5M time moved from 12.676 s to 29.355 s.
Do **not** divide the Phase 3 absolute times by the Phase 2 table. Phase 3
speedups use a same-campaign `mpi-1` baseline, and weak efficiency uses paired
1-rank references. Full data: `results/phase3_mpi.{json,csv,md}`; environment:
`results/phase3_environment.txt` (captured with `git_dirty=yes` before the final
history cleanup); checksums: `results/phase3_dataset_checksums.txt`.

Strong scaling, internal median of 5 runs after one warm-up (s):

| Configuration | Workers | 100K | 1M | 5M | 5M speedup | 5M efficiency |
|---|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | 0.460 | 6.098 | 29.355 | 0.922 | 0.922 |
| OpenMP 4 | 4 | 0.240 | 2.244 | 10.773 | 2.512 | 0.628 |
| OpenMP 8 | 8 | 0.239 | 1.876 | 9.073 | 2.982 | 0.373 |
| MPI 1 | 1 | 0.517 | 5.448 | 27.058 | 1.000 | 1.000 |
| MPI 2 | 2 | 0.297 | 3.068 | 14.170 | 1.909 | 0.955 |
| MPI 4 | 4 | 0.210 | 1.931 | 8.338 | 3.245 | 0.811 |
| MPI 8 | 8 | 0.206 | 2.144 | 8.115 | 3.334 | 0.417 |
| Hybrid 2x2 | 4 | 0.209 | 2.836 | 8.993 | 3.009 | 0.752 |
| Hybrid 4x2 | 8 | 0.209 | 1.967 | 7.374 | 3.669 | 0.459 |
| Hybrid 2x4 | 8 | 0.192 | 1.849 | 8.178 | 3.308 | 0.414 |

Weak scaling at 500,000 records per rank (the hybrid reference is 1x2 at 500K;
hybrid weak scaling was measured up to 4 ranks):

| Ranks | Records | Pure MPI (s) | MPI weak eff. | Hybrid (s) | Hybrid weak eff. |
|---:|---:|---:|---:|---:|---:|
| 1 | 500,000 | 1.276 | 1.000 | 1.138 (1x2) | 1.000 |
| 2 | 1,000,000 | 1.864 | 0.802 | 1.418 (2x2) | 0.664 |
| 4 | 2,000,000 | 3.021 | 0.474 | 3.167 (4x2) | 0.382 |
| 8 | 4,000,000 | 6.641 | 0.284 | - | - |

Key findings: pure MPI is most efficient through four ranks (0.811 at 4 ranks),
hybrid 4x2 is the fastest 5M configuration (7.374 s, 3.669x), and weak
efficiency declines because boundary planning and the rank-0 state merge remain
serial. At 100K, `mpirun` start-up (0.25-0.41 s) dominates the 0.19-0.24 s of
internal work, so no pure-MPI run beats sequential end-to-end. The full
discussion is in [docs/phase3_report.md](docs/phase3_report.md).

The benchmark provenance is recorded by the harness: strong results were
captured before the paired-reference weak rerun, and the implementation files
were committed unchanged in the Phase 3 commit series (`git log --oneline`
shows implementation, tests, measurements and documentation in that order).
`results/phase3_mpi.json` stores the strong campaign timestamp and the weak
reference runs.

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

## Historical Phase 1 baseline

Phase 1 baseline results remain in `results/phase1_baseline.*`:

| Records | Median time (s) | Throughput (records/s) | Findings |
|---:|---:|---:|---:|
| 100,000 | 0.543 | 184,069 | 2,018 |
| 1,000,000 | 5.393 | 185,412 | 2,018 |
| 5,000,000 | 27.225 | 183,655 | 2,575 |
| 10,000,000 | 56.055 | 178,395 | 2,063 |

**Important:** these are historical values measured on 29 Nov on a different
host state. They are the Phase 1 deliverable, not the baseline for the Phase 2
speedups above. Do not divide the Phase 2 table by this table; doing so mixes
sessions and produces a false cross-phase speedup. Use the same-session recheck
above for the Phase 1 vs Phase 2 comparison.

## Parallel design

- The input is mapped read-only with `mmap` and split into contiguous byte
  ranges. CSV boundaries advance to the next newline outside a quoted field;
  syslog boundaries advance to the next newline. The OpenMP, MPI and hybrid
  builds share this code in `src/chunked.cpp`, so they cannot split records
  differently.
- The CSV header is parsed once and its column mapping is shared read-only.
- In the OpenMP build, each chunk is parsed into a private `Analyzer` with
  `#pragma omp parallel for schedule(dynamic, 1)`.
- In the MPI build, rank 0 detects the format, scans boundaries and broadcasts
  the chunk plan. Every rank maps the file and parses a contiguous block of
  chunks; rank 0 merges serialized partial states in rank order, then runs the
  detection rules once.
- The hybrid build combines both levels: each rank parses its local chunks with
  OpenMP, merges them in chunk order, then participates in the MPI reduction.
- Partial analyzers are merged in file order; per-IP timestamp vectors and
  error-minute buckets are combined before the detection rules run once. This
  is what makes findings that cross chunk and rank boundaries correct.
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
include/log_analyzer/   headers: parser internals, chunking, OpenMP, MPI
src/                    parsers, analyzer, reports, CLI, mains, parallel.cpp,
                        chunked.cpp, mpi.cpp
tools/gen_dataset.cpp   dataset generator
tests/                  run_tests.py, compare_parallel.py, compare_mpi.py,
                        test_gui.py, mpi_wrapper.sh and fixtures/
gui/                    light-theme dashboard (HTML, CSS, vanilla JS)
scripts/gui.py          local dashboard server and analyzer API
scripts/benchmark.py    Phase 1 benchmark harness
scripts/benchmark_parallel.py  Phase 2 OpenMP benchmark harness
scripts/benchmark_mpi.py       Phase 3 strong/weak/hybrid benchmark harness
scripts/recheck_phase1_baseline.py  same-session Phase 1 vs Phase 2 check
scripts/recompute_parallel_metrics.py  re-aggregate stored per-run metrics
scripts/demo_phase4.py  same-session sequential vs parallel demonstration
scripts/make_report_assets.py  build the LaTeX demo table/chart from JSON
scripts/package.py      clean submission ZIP (excludes build/ and generated data)
data/                   sample inputs; generated datasets are ignored
docs/design.md          design notes and parallel plan
docs/phase2_report.md   Phase 2 implementation, correctness and performance report
docs/phase3_report.md   Phase 3 MPI/hybrid report, trade-offs and CP mapping
docs/final_report.tex   final report source (eight sections)
docs/final_report.pdf   compiled final report
docs/RUNBOOK.md         per-phase build, test, demo and report commands
docs/GUI.md             dashboard views, API routes, design and verification
docs/viva_notes.md      presentation plan and likely viva questions
results/                benchmark output and Phase 4 demo evidence
```

## Submission packaging

```bash
make package            # ../Parallel-Log-SIEM-Analytics-submission.zip
```

The archive includes the compiled report PDF, the tagged Git history, the demo
evidence, the dashboard and the source. It excludes `build/`,
`data/generated/`, Python caches, object files, LaTeX intermediate files and
temporary results.
`scripts/package.py --no-git` omits the history if the course does not want it
in the archive.


## Limitations

- MPI was tested on one WSL2 node with up to eight ranks; multi-node execution
  and high-latency interconnects were not available. The implementation uses
  standard MPI point-to-point and collective operations, but interconnect
  performance is unmeasured.
- The CSV boundary scan, rank-0 reduction and final `finalize()` are serial, so
  they limit strong scaling under Amdahl's law.
- Partial analyzer states are serialized with a host-endian binary format for
  same-architecture MPI ranks; it is not a portable on-disk format.
- Per-IP timestamps are kept in memory, so memory grows with input size and the
  rank-0 merge holds a full copy of the global timestamp state.
- Event classification is keyword-based and header detection is heuristic.
- Syslog support is a subset, and working hours are UTC only.
- Benchmarks come from a shared WSL2 laptop, not an isolated machine.

## Team

Muhammad Adeel Haider, Wazeema Eeman, Sohaib Shehzad
