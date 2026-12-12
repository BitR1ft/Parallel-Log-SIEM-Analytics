# Phase 3 Report - MPI and Hybrid MPI + OpenMP

**Course:** CS426 Parallel and Distributed Computing, NCSA, Air University (Fall 2026)  
**Project:** Parallel Log and SIEM Analytics Engine  
**Phase:** 3 - Full Parallel Suite and Draft Report (Week 13)  
**Team:** Muhammad Adeel Haider, Wazeema Eeman, Sohaib Shehzad  
**Measurement date:** 11-12 December 2026 (UTC)

## 1. Summary

Phase 3 delivers two correct parallel implementations: a pure MPI build and an
MPI + OpenMP hybrid. Both reproduce the sequential analytical report exactly
(592 field-by-field comparisons, 25/25 integration tests each, ASan/UBSan
clean). On the 5,000,000-record strong-scaling workload, pure MPI improves from
27.058 s at one rank to 8.338 s at four ranks (3.245x, 0.811 efficiency) and
8.115 s at eight ranks (3.334x, 0.417 efficiency). The best measured
configuration is the 4-rank x 2-thread hybrid at 7.374 s (3.669x versus MPI-1,
0.459 efficiency), 9.1% faster than MPI-8 and 18.7% faster than OpenMP-8. At
four workers, pure MPI (8.338 s) beats both hybrid 2x2 (8.993 s) and OpenMP-4
(10.773 s). Weak scaling at 500,000 records per rank falls to efficiencies of
0.802, 0.474 and 0.284 at 2, 4 and 8 ranks, reflecting the serial planning and
reduction tail, memory bandwidth and SMT sharing. At 100,000 records, `mpirun`
start-up adds 0.25-0.41 s to wall time and dominates the 0.19-0.24 s of internal
work, so the parallel builds do not improve one-shot latency at that size. The
overall finding is that rank-level parallelism is most efficient up to the four
physical cores, and that a 4x2 hybrid split is the best use of the eight logical
CPUs on this host.

Phase 3 completes the parallel suite with two new programs:

- `build/log_analyzer_mpi` - a pure MPI implementation;
- `build/log_analyzer_hybrid` - an MPI + OpenMP hybrid in which each rank
  parses its local chunks with OpenMP threads.

Both programs use the same quote-aware chunk planner and the same parser
functions as the sequential and OpenMP builds. Rank 0 detects the input format,
scans record boundaries and broadcasts a partition plan. Every rank maps the
file read-only and parses one contiguous block of chunks. Non-root ranks send a
serialized partial `Analyzer` state to rank 0, which merges the states in rank
order and runs the five detection rules once. The hybrid build performs the
same rank-local parsing with an OpenMP loop, merges local chunks in file order,
and then joins the MPI reduction.

The analytical output is exactly the same as the sequential build. The 25-test
integration suite passes for the pure MPI build and for the hybrid build, and a
dedicated comparison harness checks the complete JSON, CSV and text reports
with only timing and phase metadata removed. AddressSanitizer and UBSan runs are
clean. Measured strong scaling, weak scaling and hybrid trade-offs are reported
in Section 6; the measurements and their limitations are discussed in Section 7.

## 2. Deliverables

| Item | Location |
|---|---|
| Shared chunk planner and chunk parsers | `include/log_analyzer/chunked.hpp`, `src/chunked.cpp` |
| MPI planning, reduction and transport | `include/log_analyzer/mpi.hpp`, `src/mpi.cpp` |
| MPI/hybrid entry point | `src/mpi_main.cpp` |
| Partial-state serialization | `Analyzer::serialize`, `Analyzer::deserialize` in `src/analyzer.cpp` |
| Pure MPI binary | `build/log_analyzer_mpi` (`-DUSE_MPI`) |
| Hybrid binary | `build/log_analyzer_hybrid` (`-DUSE_MPI -fopenmp -DUSE_OPENMP`) |
| MPI test launcher | `tests/mpi_wrapper.sh` |
| MPI/hybrid comparison harness | `tests/compare_mpi.py` |
| Strong/weak/hybrid benchmark harness | `scripts/benchmark_mpi.py` |
| Measured results | `results/phase3_mpi.{json,csv,md}` |
| Environment and dataset provenance | `results/phase3_environment.txt`, `results/phase3_dataset_checksums.txt` |
| Build and test integration | `Makefile` targets `test-mpi`, `test-hybrid`, `compare-mpi`, `sanitize-test-mpi`, `sanitize-test-hybrid`, `benchmark-mpi` |

`make -j4` builds four analyzers plus the dataset generator when an MPI compiler
is available: sequential, OpenMP, pure MPI, and hybrid.

## 3. Design

### 3.1 Process model and data flow

```text
rank 0                                    ranks 1..N-1
  │                                            │
  ├─ detect format, inspect CSV header          │
  ├─ scan record boundaries                      │
  ├─ plan chunks (4 or 8 per rank)              │
  ├─ encode plan ───── MPI_Bcast ─────────────► decode plan
  │                                            │
  ├─ mmap file                                  ├─ mmap file
  ├─ parse own contiguous chunk block           ├─ parse own contiguous chunk block
  │                                            │
  ├─ merge local chunks                         ├─ serialize partial Analyzer
  │                                            ├─ MPI_Send length + bytes ─┐
  │◄───────────────────────────────────────────────────────────────────────┘
  ├─ receive states in rank order
  ├─ merge into global Analyzer
  ├─ finalize() once: statistics + five rules
  └─ write report (rank 0 only)
```

Only rank 0 writes the report. Every rank executes the same command line and
calls `analyze_mpi`; the function is collective. Errors in planning are
broadcast to all ranks, and a failed file open is detected with `MPI_Allreduce`,
so all ranks return the same failure instead of leaving peers blocked.

### 3.2 Partitioning and load balance

The static partition is chosen once, before parsing. Candidate cut points are
placed at approximately equal byte intervals and advanced to the start of the
next complete record:

- **Syslog:** the next `\n`.
- **CSV:** the next newline outside a quoted field. One quote-state scan handles
  doubled quotes and embedded newlines, so a logical record is never split.

The default is four chunks per rank for pure MPI and eight chunks per rank for
the hybrid build. The extra chunks in the hybrid build give the OpenMP dynamic
schedule enough independent work near the end of a rank's range. `--chunk-kb N`
forces an explicit target size for experiments, with a hard cap of 65,536
chunks.

Chunks are assigned to ranks as contiguous blocks: rank `r` receives a
contiguous group of chunk indices, not a round-robin sample. This keeps each
rank's file access sequential and makes the local merge order the same as file
order. Because each chunk is a complete-record range, no rank needs a
preceding record's bytes to parse its first line.

### 3.3 Partial state and deterministic reduction

An `Analyzer` accumulates raw counters, per-IP timestamp vectors, restricted
resource timestamp vectors, error-minute buckets and malformed samples. The
detection rules are **not** evaluated per chunk or per rank. Evaluating them
locally would miss a failed-login burst, error spike or restricted-resource
burst that crosses a rank boundary, and could double-count findings at the
edges.

`Analyzer::serialize()` writes the pre-finalization state in a compact binary
format: scalar counters, fixed-size severity/event/rule arrays, per-IP stats
with their timestamp vectors, error buckets and the first malformed samples.
`deserialize()` validates the magic header, lengths and bounds before rebuilding
the state. Findings are not serialized because they do not exist until
`finalize()` runs on rank 0.

Rank 0 merges the local state first, then states from ranks 1 to N-1 in rank
order. Each merge sums counters and arrays, combines per-IP entries by key,
concatenates timestamp vectors, sums minute buckets, and keeps malformed
samples in file order. `finalize()` then runs all five rules exactly once.
Finding order is the same deterministic sort used in Phases 1 and 2.

The reduction is deliberately centralized: one receiver gives deterministic
order and a single `finalize()`, at the cost of a serial rank-0 tail. That
trade-off is measured and discussed in Section 7.

### 3.4 Hybrid rank-local parallelism

In the hybrid build, each rank parses its local chunk block with:

```cpp
#pragma omp parallel for schedule(dynamic, 1) num_threads(threads)
for (long long index = 0; index < static_cast<long long>(count); ++index) {
    auto analyzer = make_unique<Analyzer>(config);
    // parse plan.chunks[begin + index] into analyzer
    partial[index] = move(analyzer);
}
```

Each OpenMP iteration owns a private `Analyzer`, so there is no mutable shared
state during parsing. The rank then merges its partial analyzers in chunk order
and serializes one local state for the MPI reduction. The hybrid build therefore
has two deterministic merge levels: OpenMP chunks into a rank, then ranks into
rank 0.

`--threads N` controls the OpenMP team size per rank. The total worker count is
`ranks * threads`. Section 6 compares pure MPI (`Rx1`), pure OpenMP (`1xT`) and
hybrid (`RxT`) at the same total worker count.

### 3.5 Relationship to Phase 2

The OpenMP implementation was refactored to consume `chunked.cpp`. The CSV
boundary scanner, header inspection, logical-line reader, chunk planners and
per-chunk parsers are now shared by the OpenMP, MPI and hybrid builds. This
removes the risk of the three parallel implementations drifting apart at chunk
edges. Phase 2 output and options are unchanged.

## 4. Correctness evidence

### 4.1 Integration tests

| Build | Command | Result |
|---|---|---|
| Sequential | `make test-sequential` | 25 passed, 0 failed |
| OpenMP | `make test-parallel` | 25 passed, 0 failed |
| Pure MPI, 2 ranks | `make test-mpi` | 25 passed, 0 failed |
| Hybrid, 2 ranks x 2 threads | `make test-hybrid` | 25 passed, 0 failed |
| Pure MPI + ASan/UBSan | `make sanitize-test-mpi` | 25 passed, 0 failed |

The hybrid build was additionally rebuilt with
`-O1 -g -fsanitize=address,undefined -DUSE_MPI -fopenmp -DUSE_OPENMP` and run
through the full suite at 2 ranks x 2 threads (`make sanitize-test-hybrid`):
**25 passed, 0 failed**, with no AddressSanitizer or UndefinedBehaviorSanitizer
diagnostics. Pure MPI sanitizer results are shown in the table above.

The integration suite covers CSV/syslog parsing, quoted fields with embedded
newlines, reordered and missing headers, malformed records, empty input, all
five rules, report formats, output files, CLI errors, IPv6 and timestamp
variants. The MPI wrapper runs the same tests through `mpirun`, so rank
planning, transport and reduction are exercised by every test.

### 4.2 Field-by-field comparison

`tests/compare_mpi.py` runs the sequential build and each parallel build on:

- every fixture in `tests/fixtures/`, including the CSV multiline and syslog
  boundary fixtures;
- `data/sample.csv` and `data/sample_syslog.log`;
- a generated 100,000-record CSV dataset.

The JSON report is compared with only `timing` and `phase` removed. The CSV
report is compared with only `timing` rows removed. The text report is compared
with only the phase title and timing lines removed. Boundary fixtures are forced
through 1, 2, 4 and 8 KiB chunks, which places cuts inside quoted fields,
embedded newlines and mixed syslog records.

The matrix covers pure MPI ranks `1, 2, 4, 8` and hybrid splits `1x4`, `2x2`,
`4x2` and `2x4`. Result:

**592 comparisons passed, 0 failed.** The matrix covers 16 inputs x 8 parallel
configurations (MPI ranks 1, 2, 4, 8 and hybrid splits 1x4, 2x2, 4x2, 2x4), with
the boundary fixtures additionally forced through 1, 2, 4 and 8 KiB chunks. Each
case is checked in all three report formats.

A rank-1 MPI run is also compared, so the MPI transport and serialization path
is checked even without a second process. The comparison does not rely on
summary counts alone: every analytical field, finding and malformed sample must
match.

### 4.3 Determinism

The chunk plan is deterministic for a fixed file and rank count. Chunks are
merged in file order, remote states are merged in rank order, and per-IP maps
are keyed deterministically. The existing finding sort provides a stable final
order. Repeated runs therefore produce identical analytical output; only the
`timing` object changes.

## 5. Experimental method

### 5.1 Machine and toolchain

| Item | Value |
|---|---|
| Host | WSL2 on Windows, Linux kernel 6.18.58.1-microsoft-standard-WSL2 |
| Distribution | Ubuntu 26.04.1 LTS |
| CPU | AMD Ryzen 5 PRO 3500U with Radeon Vega Mobile Gfx |
| Cores / logical CPUs | 4 physical cores, 8 logical CPUs (SMT) |
| Memory | 7,050,916 kB (~6.7 GiB) visible to WSL2 |
| Compiler | g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0 |
| MPI | MPICH 4.3.2, Hydra launcher 4.3.2, `ch4:ucx` device |
| Build flags | `-O2 -std=c++17 -Wall -Wextra -Wpedantic` |
| OpenMP flags | `-fopenmp -DUSE_OPENMP` |
| MPI flags | `-DUSE_MPI` |
| Hybrid flags | `-DUSE_MPI -fopenmp -DUSE_OPENMP` |
| Python | 3.13.18 |

The environment is captured automatically in
`results/phase3_environment.txt`, including the Git commit, load average and a
CPU-frequency snapshot. WSL2 is a shared virtualized environment; absolute
times are not portable across sessions.

Provenance note: the strong campaign was measured from a working tree with the Phase 3
changes uncommitted (`git_dirty=yes` in the environment capture). The
environment file keeps the pre-cleanup base hash as measurement provenance.
The implementation files were committed unchanged after the campaign under the
Phase 3 commit series, so the committed code is the code that was measured. The weak campaign was rerun later with the paired-reference method; it
reuses the stored strong rows, and `results/phase3_mpi.json` records the strong
campaign timestamp under `strong_source`.

### 5.2 Workload

Datasets are generated by `build/gen_dataset --seed 426` with the documented
30-day span. Generation happens before timing and is excluded from every
measurement. The strong-scaling campaign uses 100,000, 1,000,000 and 5,000,000
records. The weak-scaling campaign uses 500,000 records per rank, giving
500,000, 1,000,000, 2,000,000 and 4,000,000 records for 1, 2, 4 and 8 ranks.
Each measured weak-scaling run is paired with a fresh 1-rank run on the
500,000-record dataset, because the host performance state moved by up to 3x
between measurement blocks.

SHA-256 checksums of the generated files are written to
`results/phase3_dataset_checksums.txt`.

### 5.3 Configurations

| Campaign | Configurations | Purpose |
|---|---|---|
| Strong | sequential, OpenMP 1/4/8, MPI 1/2/4/8, hybrid 2x2/4x2/2x4 | fixed problem size, vary workers |
| Weak | MPI 1/2/4/8 at 500K records per rank | fixed per-rank work, grow problem; each measurement paired with a 1-rank reference |
| Weak hybrid | hybrid 1x2/2x2/4x2 at 500K records per rank | hybrid weak scaling with a paired 1x2 reference |

The pure MPI strong-scaling baseline is the same-session `mpi-1` internal
median. OpenMP rows use the same `mmap`/chunk/parser path and are included for a
fair same-session comparison. The sequential row is reported separately because
the Phase 1 binary uses buffered `ifstream`, a different I/O path.

### 5.4 Timing definitions and run protocol

- **Internal time** is the analyzer's own `processing_seconds`. For MPI and
  hybrid rows it includes format detection, boundary planning, parsing,
  serialization and the rank-0 reduction, but excludes `MPI_Init` and the
  `mpirun` launcher. It is the metric used for speedup and efficiency.
- **Wall time** is the external `perf_counter` interval around the complete
  process, including `mpirun` start-up and teardown. It is the user-observed
  one-shot latency.
- **Speedup** is the baseline internal median divided by the row internal
  median. **Efficiency** is speedup divided by the total worker count
  (`ranks * threads`).
- **Weak efficiency** is the median per-run ratio of the adjacent 1-rank
  reference internal time on the 500,000-record dataset to the N-rank internal
  time at N x 500,000 records. A reference run starts immediately before or
  after each measured run, alternating with run parity, so both sides of every
  ratio see the same host state.

Each configuration gets one untimed warm-up. Five measured runs follow, and
configurations are interleaved run-by-run (forward order, then reversed) to
reduce drift within a dataset. Reported values are medians; min-max ranges are
kept in the result files. Reference runs are stored in `runs_detail` with the
`weak-reference` and `weak-hybrid-reference` campaign labels.

MPI processes are launched with `mpirun -n RANKS -bind-to none`. Explicit rank
binding was avoided because pinning each rank to one core would also pin the
hybrid OpenMP threads of that rank to the same core, which would make the
hybrid comparison meaningless. The OS scheduler therefore places processes and
threads freely on the 8 logical CPUs.

### 5.5 Correctness of measured configurations

Every benchmark configuration must report the same valid-record,
malformed-record and finding counts as the sequential baseline; the harness
aborts if they differ. The stronger check is Section 4.2: the full JSON, CSV and
text reports are compared field-by-field with only timing and phase metadata
removed.

## 6. Measured results

All values in this section are medians of five measured runs after one untimed
warm-up. Strong-scaling speedups use the same-session `mpi-1` internal median as
the baseline; the sequential row is shown for reference but uses a different
I/O path. Min-max ranges and every individual run are stored in
`results/phase3_mpi.json`.

### 6.1 Strong scaling (fixed problem size)

**Table 6.1 - Internal median time (s).**

| Configuration | Workers | 100K | 1M | 5M |
|---|---:|---:|---:|---:|
| sequential | 1 | 0.460 | 6.098 | 29.355 |
| OpenMP 1 thread | 1 | 0.560 | 5.211 | 30.741 |
| OpenMP 4 threads | 4 | 0.240 | 2.244 | 10.773 |
| OpenMP 8 threads | 8 | 0.239 | 1.876 | 9.073 |
| MPI 1 rank | 1 | 0.517 | 5.448 | 27.058 |
| MPI 2 ranks | 2 | 0.297 | 3.068 | 14.170 |
| MPI 4 ranks | 4 | 0.210 | 1.931 | 8.338 |
| MPI 8 ranks | 8 | 0.206 | 2.144 | 8.115 |
| Hybrid 2x2 | 4 | 0.209 | 2.836 | 8.993 |
| Hybrid 4x2 | 8 | 0.209 | 1.967 | 7.374 |
| Hybrid 2x4 | 8 | 0.192 | 1.849 | 8.178 |

**Table 6.2 - 5,000,000-record speedup, efficiency and Karp-Flatt serial
fraction.**

| Configuration | Workers | Speedup vs MPI-1 | Efficiency | Karp-Flatt e | Wall (s) |
|---|---:|---:|---:|---:|---:|
| sequential | 1 | 0.922 | 0.922 | - | 29.449 |
| OpenMP 1 thread | 1 | 0.880 | 0.880 | - | 30.790 |
| OpenMP 4 threads | 4 | 2.512 | 0.628 | 0.198 | 10.818 |
| OpenMP 8 threads | 8 | 2.982 | 0.373 | 0.240 | 9.140 |
| MPI 1 rank | 1 | 1.000 | 1.000 | - | 27.381 |
| MPI 2 ranks | 2 | 1.909 | 0.955 | 0.047 | 14.458 |
| MPI 4 ranks | 4 | 3.245 | 0.811 | 0.078 | 8.641 |
| MPI 8 ranks | 8 | 3.334 | 0.417 | 0.200 | 8.523 |
| Hybrid 2x2 | 4 | 3.009 | 0.752 | 0.110 | 9.269 |
| Hybrid 4x2 | 8 | 3.669 | 0.459 | 0.169 | 7.811 |
| Hybrid 2x4 | 8 | 3.308 | 0.414 | 0.203 | 8.482 |

![Strong scaling on 5,000,000 records](../results/phase3_strong_speedup.png)

On the 5,000,000-record dataset, MPI scales cleanly through four ranks:
1.909x at two ranks, 3.245x at four, then only 3.334x at eight. Doubling from
four to eight workers adds just 2.7% throughput, because the eight workers share
four physical cores and because rank 0's planning and reduction tail is fixed or
growing. The hybrid 4x2 split is the fastest configuration at 7.374 s, 9.1%
ahead of MPI-8 and 18.7% ahead of OpenMP-8. Against the sequential wall time of
29.449 s, hybrid 4x2 delivers 3.77x end-to-end; MPI-4 delivers 3.41x and MPI-8
3.46x.

The 1,000,000-record dataset shows a different ordering. Hybrid 2x4 is fastest
at 1.849 s, narrowly ahead of OpenMP-8 (1.876 s) and MPI-4 (1.931 s); MPI-8
regresses to 2.144 s. With less work per rank, the eight-process reduction and
process-management cost outweighs the extra parallelism. At 100,000 records the
internal times still favour hybrid 2x4 (0.192 s), but wall time does not: MPI
launch overhead dominates, as Table 6.3 shows.

**Table 6.3 - 100,000-record internal versus wall time (s).**

| Configuration | Internal | Wall | Launch/teardown gap |
|---|---:|---:|---:|
| sequential | 0.460 | 0.472 | 0.011 |
| OpenMP 8 threads | 0.239 | 0.254 | 0.015 |
| MPI 1 rank | 0.517 | 0.792 | 0.275 |
| MPI 4 ranks | 0.210 | 0.495 | 0.285 |
| MPI 8 ranks | 0.206 | 0.616 | 0.410 |
| Hybrid 2x4 | 0.192 | 0.442 | 0.250 |

For a single 100,000-record file, the best end-to-end time is 0.442 s with
hybrid 2x4, only 6% below the sequential 0.472 s, while MPI-8 is 30% slower than
sequential in wall time despite a 2.5x internal speedup. Launch overhead, not
analytical work, is the limiting factor at this size.

### 6.2 Weak scaling (fixed records per rank)

Each rank receives 500,000 records. The paired-reference method described in
Section 5.4 is used because host speed drifted by up to 3x between blocks; a
fresh 1-rank run on the 500,000-record dataset brackets every measured run.

**Table 6.4 - Pure MPI weak scaling.**

| Configuration | Workers | Records | Internal median (s) | Throughput (records/s) | Weak efficiency |
|---|---:|---:|---:|---:|---:|
| MPI 1 rank | 1 | 500,000 | 1.276 | 391,888 | 1.000 |
| MPI 2 ranks | 2 | 1,000,000 | 1.864 | 536,484 | 0.802 |
| MPI 4 ranks | 4 | 2,000,000 | 3.021 | 662,048 | 0.474 |
| MPI 8 ranks | 8 | 4,000,000 | 6.641 | 602,344 | 0.284 |

**Table 6.5 - Hybrid MPI + OpenMP weak scaling (2 threads per rank).**

| Configuration | Workers | Records | Internal median (s) | Throughput (records/s) | Weak efficiency |
|---|---:|---:|---:|---:|---:|
| Hybrid 1x2 | 2 | 500,000 | 1.138 | 439,406 | 1.000 |
| Hybrid 2x2 | 4 | 1,000,000 | 1.418 | 705,007 | 0.664 |
| Hybrid 4x2 | 8 | 2,000,000 | 3.167 | 631,468 | 0.382 |

![Weak scaling at 500,000 records per rank](../results/phase3_weak_efficiency.png)

Weak efficiency falls monotonically. Pure MPI retains 0.802 at two ranks,
0.474 at four and 0.284 at eight. The four-rank step crosses from two to four
physical cores and adds two more state messages to the rank-0 merge; the
eight-rank step adds SMT sharing on top of that. Throughput peaks at four ranks
(662,048 records/s) and then declines at eight (602,344 records/s), so adding
processes beyond the physical core count no longer improves aggregate
throughput. The hybrid series follows the same shape: 0.664 at 2x2 and 0.382 at
4x2, with its best throughput at 2x2 (705,007 records/s).

### 6.3 Hybrid trade-off at fixed worker counts (5,000,000 records)

**Table 6.6 - Internal median time (s) at equal total worker counts.**

| Workers | Pure MPI | Hybrid | Pure OpenMP | Best |
|---:|---:|---:|---:|---|
| 4 | 8.338 (4x1) | 8.993 (2x2) | 10.773 (1x4) | MPI 4x1 |
| 8 | 8.115 (8x1) | 7.374 (4x2), 8.178 (2x4) | 9.073 (1x8) | Hybrid 4x2 |

![Hybrid trade-off at fixed worker counts](../results/phase3_hybrid_tradeoff.png)

At four workers, pure MPI is 7.9% faster than hybrid 2x2 and 29.2% faster than
OpenMP-4. At eight workers the ordering reverses: hybrid 4x2 is 9.1% faster
than MPI-8, 9.8% faster than hybrid 2x4 and 18.7% faster than OpenMP-8. The
4x2 split wins because four MPI ranks preserve rank-level memory parallelism
while the second thread per rank uses the SMT sibling that a fifth or eighth
rank would otherwise contend for. Widening each rank to four threads (2x4) is
worse: only two ranks issue memory traffic, and each rank carries a larger
serial merge before the MPI reduction.

## 7. Trade-off analysis

### 7.1 What the Karp-Flatt fraction shows

The experimentally determined serial fraction of Karp and Flatt is

```text
e(p) = (1/S(p) - 1/p) / (1 - 1/p),
```

where `S(p)` is speedup at `p` workers. It measures the fraction of work that
does not benefit from adding workers, but it attributes **all** non-ideal
behaviour - serial code, communication, load imbalance and resource contention -
to one number. It is therefore a diagnostic, not proof of a single serial region.

At 5,000,000 records the pure-MPI values are 0.047 at two ranks, 0.078 at four
and 0.200 at eight. The hybrid values are 0.110 for 2x2, 0.169 for 4x2 and 0.203
for 2x4; OpenMP gives 0.198 at four threads and 0.240 at eight. Two conclusions
follow. First, pure MPI is close to ideal through four ranks: at `p=4`,
`e=0.078` is consistent with a small serial planning/reduction tail plus normal
communication cost. Second, every eight-worker configuration lands near
`e=0.17-0.24`, regardless of paradigm. That common floor points to a shared
cause - four physical cores serving eight workers, shared memory bandwidth and
the fixed rank-0 tail - rather than to a defect in one implementation.

The fraction rises with `p` instead of staying constant, so it must not be
extrapolated as a fixed Amdahl serial fraction. Doubling the rank count changes
which overhead dominates; a constant-`e` prediction of the eight-rank speedup
would be too optimistic.

### 7.2 Serial planning and centralized reduction

Two parts of the design are inherently serial in the current implementation.

1. **Boundary planning runs only on rank 0.** It reads the file to find
   complete-record cut points, including a quote-state scan for CSV. Its cost is
   proportional to file size and is paid before any rank can parse. At 5M
   records this is a full pass over the input in addition to the parallel parse.
2. **The reduction is centralized.** Every non-root rank serializes its
   per-IP timestamp vectors, error buckets and counters and sends one message to
   rank 0. Rank 0 parses its own block, receives the other states in rank order,
   merges them, and only then runs `finalize()`. The merge cost grows with the
   total number of events and distinct IPs, and it is not overlapped with
   parsing.

This explains the shape of the weak-scaling curve. With fixed work per rank,
the parallel parse time stays roughly constant, but the rank-0 merge processes
the whole problem and therefore grows linearly with the rank count. Observed
weak efficiency falls from 0.802 at two ranks to 0.474 at four and 0.284 at
eight, while aggregate throughput peaks at four ranks and then declines. The
same tail is visible in strong scaling as the jump in `e` from 0.078 at four
ranks to 0.200 at eight.

A scalable redesign would parallelize boundary discovery (range scans with
quote-state repair at range edges), replace the star reduction with a tree or
hierarchical merge, and overlap receipt of remote states with local parsing.
Those changes target the measured bottleneck; simply adding ranks does not.

### 7.3 Ranks versus threads, SMT and memory bandwidth

The host has four physical cores and eight logical CPUs. Pure MPI uses one
process per core and is the most efficient choice up to four workers: 0.955
efficiency at two ranks and 0.811 at four. The fifth through eighth ranks share
SMT siblings and the same memory system, so MPI-8 improves on MPI-4 by only
2.7% (8.115 s versus 8.338 s) while doubling the worker count.

Threads are cheaper than extra ranks once the physical cores are occupied. At
eight total workers, hybrid 4x2 beats MPI-8 by 9.1% and OpenMP-8 by 18.7%.
The hybrid keeps four independent rank address spaces and four MPI messages,
then uses one additional thread per rank for the SMT sibling. Pure OpenMP has
only one address space and one process, and its eight threads contend for the
same allocator and per-thread analyzer structures; it is 10.6% slower than
MPI-8 and 18.7% slower than hybrid 4x2 at 5M.

The split must not be too wide. Hybrid 2x4 (two ranks, four threads each) is
10.9% slower than hybrid 4x2. Two ranks issue less independent memory traffic,
each rank performs a larger local merge, and the rank-0 serial tail still sees
the whole problem. The practical rule on this host is: use one rank per physical
core first, then add one thread per rank for SMT, rather than adding more ranks
or widening a few ranks.

### 7.4 Problem size and launch overhead

Parallel efficiency is not the only cost. `mpirun` start-up and teardown add
0.25-0.41 s to every MPI job on this host, while OpenMP adds about 0.01 s. For
100,000 records the internal work is 0.19-0.24 s, so launch overhead is larger
than the computation itself. MPI-8 has the best internal time among the pure MPI
rows (0.206 s) but a wall time of 0.616 s, 30% worse than sequential. Hybrid 2x4
is the only parallel configuration that beats sequential end-to-end at 100K,
and only by 6% (0.442 s versus 0.472 s).

The crossover is between 100K and 1M records. At 1M, hybrid 2x4 (1.849 s) and
OpenMP-8 (1.876 s) are effectively tied, with MPI-4 at 1.931 s. At 5M, the
parallel work is large enough that hybrid 4x2 delivers 3.77x against the
sequential wall time. For small files or interactive use, the sequential or
OpenMP build is the correct engineering choice; MPI should be reserved for
large inputs or batch pipelines where its start-up cost is amortized.

### 7.5 Why the sequential baseline is reported separately

The Phase 1 sequential build uses buffered `ifstream`, while the OpenMP, MPI and
hybrid builds use `mmap` and the shared chunk parser. The sequential row is
therefore not a pure processor-count baseline: it changes the I/O path as well.
At 5M, MPI-1 (27.058 s) is slightly faster than sequential (29.355 s), which
would imply a nonsensical speedup below one if sequential were used as the
scaling baseline. For that reason all scaling claims use same-session `mpi-1`,
and sequential comparisons are labelled end-to-end. The same caveat applies to
the Phase 2 report.

### 7.6 Engineering recommendation

| Scenario | Recommended configuration | Reason |
|---|---|---|
| Small file (<100K), one-shot | Sequential or OpenMP | MPI launch cost exceeds the work; OpenMP adds almost no start-up |
| 1M records on this 4C/8T host | Hybrid 2x4 or OpenMP-8 | 1.849 s versus 1.876 s is within run-to-run noise; OpenMP is simpler |
| 5M records, maximum throughput | Hybrid 4x2 | 7.374 s; best measured internal and wall time |
| 5M records, simplest robust parallel code | Pure MPI 4 ranks | 8.338 s, 0.811 efficiency, no thread tuning, direct path to multi-node |
| Multi-node or ranks much larger than cores | Pure MPI | Rank-level distribution is the portable scaling dimension; hybrid per node if memory bandwidth per rank is the limit |

The trade-off is therefore not "MPI versus OpenMP" in the abstract. Pure MPI
wins at four workers because process-level parallelism matches the four physical
cores. Hybrid wins at eight workers because it uses SMT without paying for four
extra MPI states and messages. OpenMP is the lowest-overhead choice for small
inputs but the weakest at high worker counts on this workload. These conclusions
are specific to a single 4-core WSL2 host and a synthetic CSV workload; a
multi-node cluster or a different record-size distribution could change the
crossover.

## 8. CP mapping table

The table below maps each Week-13 course-project (CP) requirement to the
implementation and the evidence that satisfies it.

| CP item | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| CP-1 | Second paradigm complete and correct | Pure MPI planner, rank-local parsing, serialized state reduction | `src/mpi.cpp`; 25/25 MPI tests; field-by-field comparison at ranks 1/2/4/8 | Complete |
| CP-2 | Hybrid complete and correct | MPI + OpenMP per-rank parsing with two-level deterministic merge | `log_analyzer_hybrid`; 25/25 hybrid tests; hybrid comparison splits | Complete |
| CP-3 | Systematic strong scaling | Fixed 100K/1M/5M datasets, ranks 1/2/4/8, five measured runs plus warm-up | `results/phase3_mpi.{json,csv,md}`, Section 6 | Complete |
| CP-4 | Weak scaling where applicable | Fixed 500K records per rank, ranks 1/2/4/8, plus hybrid 2-thread weak scaling | `results/phase3_mpi.{json,csv,md}`, Section 6 | Complete |
| CP-5 | Trade-off analysis | Pure MPI vs OpenMP vs hybrid at 4 and 8 total workers; serial-tail and communication analysis | Section 7 | Complete |
| CP-6 | Full professional draft report | This document, with method, correctness, results, threats to validity and reproducibility | `docs/phase3_report.md` | Complete |
| CP-7 | Reproducibility | Build targets, test targets, benchmark defaults, environment capture and dataset checksums | Sections 5 and 10; `results/phase3_environment.txt`; `results/phase3_dataset_checksums.txt` | Complete |
| CP-8 | AI-assistance disclosure | Explicit disclosure of tool use and team responsibility | Section 11 | Complete |

### 8.1 Parallel-computing concept mapping

| Concept | Where it appears | How it is realized |
|---|---|---|
| Decomposition | `chunked.cpp` planners | File decomposed into complete-record byte ranges |
| Task/data mapping | `analyze_mpi` block assignment | Contiguous chunk blocks assigned to ranks; dynamic OpenMP schedule inside a rank |
| Communication | `MPI_Bcast`, `MPI_Send`, `MPI_Recv` | One plan broadcast, then one partial-state message per non-root rank |
| Synchronization | Collectives and blocking receives | Plan broadcast before parsing; rank-0 receives states before finalization |
| Load balance | Chunk count and OpenMP schedule | 4 chunks/rank pure MPI, 8 chunks/rank hybrid, `schedule(dynamic,1)` |
| Data locality | `mmap` and contiguous ranges | Each rank reads a sequential file range; no file copies between ranks |
| Performance modeling | Strong/weak campaigns | Speedup, parallel efficiency, weak efficiency, Amdahl-style serial-tail discussion |
| Scalability limits | Section 7 | Serial planning, serial reduction, memory bandwidth, SMT, small-dataset overhead |
| Determinism | Ordered merge and finding sort | Chunk order then rank order; one `finalize()` on rank 0 |
| Portability | Standard MPI/OpenMP APIs | MPICH 4.3.2 on Linux/WSL2; no shared-memory-only shortcut required by the algorithm |

## 9. Threats to validity and limitations

- **Single node.** All ranks run on one WSL2 host. The results measure
  process-level parallelism and shared-memory bandwidth, not multi-node network
  performance. No InfiniBand or Ethernet cluster was available.
- **Shared virtualized host.** Absolute times vary between sessions by up to
  about 2x on this laptop. Every speedup claim uses a baseline measured in the
  same campaign; historical Phase 1/2 tables are not divided into Phase 3
  numbers.
- **Only four physical cores.** Eight logical CPUs are four SMT pairs. The
  4-to-8-worker step shares execution resources and is expected to be much less
  efficient than the 1-to-4 step.
- **Synthetic workload.** The generator produces deterministic CSV logs with
  injected anomaly bursts. Real logs have different record-size distributions,
  IP cardinality and cache behavior.
- **Centralized reduction.** Rank 0 receives every partial state, merges it and
  runs the rules. Variable-length per-IP timestamp vectors make this tail grow
  with the number of events and distinct IPs. A distributed or hierarchical
  reduction is future work.
- **Host-endian binary state.** Serialization is intended for same-architecture
  MPI ranks, not as a portable file format.
- **No fault tolerance.** A rank crash aborts the MPI job; there is no
  checkpoint/restart or rank-failure recovery.
- **No rank binding.** `-bind-to none` is deliberate for fair hybrid
  comparisons but leaves placement to the OS. Pinning experiments are future
  work.

## 10. Reproducibility

A clean checkout builds and runs with:

```bash
make -j4
make verify                 # local tests, MPI/hybrid tests and comparisons
make benchmark-mpi          # strong, weak and hybrid campaigns
```

The exact measurement commands are:

```bash
python3 tests/compare_mpi.py --ranks 1,2,4,8 \
    --mpi-binary build/log_analyzer_mpi
python3 scripts/benchmark_mpi.py
```

The benchmark defaults are five measured runs, one warm-up, seed 426, strong
sizes 100K/1M/5M, ranks 1/2/4/8, OpenMP reference threads 1/4/8 and 500K
records per rank for weak scaling. Results are written to
`results/phase3_mpi.{json,csv,md}`; the JSON keeps every per-run observation,
not only the medians.

MPI runs use:

```bash
mpirun -n RANKS -bind-to none build/log_analyzer_mpi <dataset> --quiet
OMP_NUM_THREADS=T mpirun -n RANKS -bind-to none \
    build/log_analyzer_hybrid <dataset> --quiet --threads T
```

Create a clean submission ZIP with:

```bash
make package
```

This writes `../Parallel-Log-SIEM-Analytics-submission.zip`, includes the Git
history by default, and excludes `build/`, `data/generated/`, Python caches and
object files.

## 11. AI assistance disclosure

In line with the course's academic-integrity guidance, the team discloses that
AI coding tools were used for code refactoring, test/benchmark automation, and
drafting and editing this report. The team reviewed the implementation, ran the
tests and measurements, and is responsible for the submitted code and every
claim in this document. Raw per-run measurements, environment metadata and
dataset checksums are committed so the results can be reproduced and checked.

## 12. Conclusion

Phase 3 met its objective: the parallel suite now contains a correct pure MPI
implementation and a correct MPI + OpenMP hybrid, both built from the same
chunk planner and parser as the earlier phases. The analytical output matches
the sequential build field by field (592 comparisons), both builds pass the
25-test integration suite under normal and sanitizer builds, and the rank-ordered
partial-state merge keeps results deterministic.

On the 5,000,000-record workload, pure MPI reaches 3.245x at four ranks (0.811
efficiency) and 3.334x at eight ranks, while hybrid 4x2 is the best measured
configuration at 7.374 s - 3.669x versus MPI-1 and 3.77x versus the sequential
wall time. At four workers pure MPI is the most efficient choice; at eight
workers the 4x2 hybrid wins by using the SMT siblings without paying for four
additional MPI states. Weak scaling falls from 0.802 at two ranks to 0.474 at
four and 0.284 at eight, primarily because boundary planning and the rank-0
merge of serialized states remain serial. At 100,000 records, MPI launch
overhead dominates and no pure-MPI configuration beats sequential end-to-end.

The engineering recommendation is therefore workload-dependent: hybrid 4x2 for
maximum throughput on this 4-core/8-thread host at 5M records, pure MPI 4 ranks
when portability and simplicity matter, and sequential or OpenMP for small
one-shot inputs. Future work should parallelize boundary discovery, replace the
star reduction with a hierarchical merge, overlap remote-state receipt with
local parsing, and repeat the campaign on a multi-node cluster with hardware
counters to separate memory-bandwidth limits from host noise.

## References

1. MPI Forum. *MPI: A Message-Passing Interface Standard, Version 4.1.* 2023.
2. OpenMP Architecture Review Board. *OpenMP Application Programming Interface, Version 5.2.* 2021.
3. G. M. Amdahl. "Validity of the single processor approach to achieving large scale computing capabilities." *AFIPS Spring Joint Computer Conference*, 1967.
4. J. L. Gustafson. "Reevaluating Amdahl's law." *Communications of the ACM*, 31(5), 1988.
5. MPICH. *MPICH 4.3.2 Documentation.* Argonne National Laboratory, 2025.

## Appendix A. Result files

| File | Contents |
|---|---|
| `results/phase3_mpi.json` | Environment, method, strong/weak/hybrid summaries and every per-run observation |
| `results/phase3_mpi.csv` | One row per aggregate configuration, suitable for spreadsheets |
| `results/phase3_mpi.md` | Machine-generated tables from the same aggregates |
| `results/phase3_environment.txt` | Machine, compiler, MPI, flags, Git state and load average |
| `results/phase3_dataset_checksums.txt` | SHA-256 of every generated dataset used by the campaign |
