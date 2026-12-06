# Phase 2 Report - OpenMP Parallel Implementation

**Course:** CS426 Parallel and Distributed Computing, NCSA, Air University (Fall 2026)  
**Project:** Parallel Log and SIEM Analytics Engine  
**Phase:** 2 - First Parallel Implementation (Week 12)  
**Team:** Muhammad Adeel Haider, Wazeema Eeman, Sohaib Shehzad

## 1. Summary

Phase 2 adds a complete OpenMP implementation of the log analyzer. It uses the
same parser, analyzer rules and report writers as the Phase 1 sequential
baseline, but partitions the input into quote-aware byte ranges and analyzes
those ranges concurrently. Per-chunk results are merged deterministically and
the detection rules run once on the merged state, so findings that span a
chunk boundary are still detected.

The parallel build passes the full 25-test integration suite, the
AddressSanitizer/UBSan build and the ThreadSanitizer build. A dedicated
comparison harness checked 284 sequential-vs-parallel report comparisons across
thread counts, chunk sizes, CSV/syslog fixtures and a 100,000-record generated
dataset; all analytical values matched exactly.

On the 5,000,000-record dataset (368.9 MiB), the measured parallel scaling was
**1.63x with 2 threads, 2.39x with 4 threads and 3.38x with 8 threads**.
Scaling efficiency was 0.82, 0.60 and 0.42 respectively. The end-to-end
speedup against the sequential binary is the same at this size because the
one-thread OpenMP and sequential medians are equal. The workload is branchy,
allocation-heavy parsing rather than a dense numeric kernel, so this is below
ideal linear speedup; the observed behaviour is discussed in Section 7.

Section 5.4 resolves an important cross-phase question. The Phase 1 and Phase 2
benchmark files were captured on different days and differ by about 2x in
absolute time. Rebuilding the exact Phase 1 commit and measuring it against the
current sequential binary in one session gives ratios of 1.020, 1.011 and 0.988
at 100K, 1M and 5M records. The code did not become 2x faster; the shared WSL2
host was in a different performance state. Only same-session measurements are
used for the speedup claims.

## 2. Deliverables

| Item | Location |
|---|---|
| OpenMP implementation | `src/parallel.cpp`, `include/log_analyzer/parallel.hpp` |
| Shared parser internals | `include/log_analyzer/parser_internal.hpp` |
| Deterministic state merge | `Analyzer::merge_from` in `src/analyzer.cpp` |
| CLI options | `--threads N`, `--chunk-kb N` |
| Parallel binary | `build/log_analyzer_omp` |
| Correctness comparison | `tests/compare_parallel.py` |
| Boundary fixtures | `tests/fixtures/boundary_multiline.csv`, `tests/fixtures/boundary_syslog.log` |
| Benchmark harness | `scripts/benchmark_parallel.py` |
| Measured results | `results/phase2_openmp.{json,csv,md}` |
| Baseline recheck | `scripts/recheck_phase1_baseline.py`, `results/phase1_vs_phase2_recheck.{json,md}` |
| Dataset checksums | `results/phase2_dataset_checksums.txt` |
| Clean packaging | `scripts/package.py`, `make package` |

Both binaries are built by `make -j4`:

- `build/log_analyzer` - Phase 1 sequential baseline, unchanged in behaviour.
- `build/log_analyzer_omp` - Phase 2 OpenMP version.

## 3. Parallel design

### 3.1 Partitioning

The input file is mapped read-only with `mmap`, so workers read the same bytes
without copying the file or reopening it per thread. Candidate boundaries are
placed at roughly equal byte intervals and then advanced to the start of the
next complete record:

- **Syslog:** the next `\n`.
- **CSV:** the next newline that occurs outside a quoted field. A single
  quote-state scan is used, including doubled quotes (`""`) inside quoted
  fields, so embedded newlines are never split across chunks.

The CSV header is detected once by the main thread and the resulting
`CsvSchema` (timestamp, source IP, event type, severity, user, message,
resource and status columns) is shared read-only with every worker. Leading
blank lines before the header are counted by the main thread; blank lines after
the header are counted by the chunk that contains them.

The default target chunk size is `threads * 8` chunks, clamped to
256 KiB - 16 MiB, with a hard cap of 65,536 chunks. `--chunk-kb N` overrides
the target for experiments. The last chunk always ends at EOF, so the chunks
are contiguous and cover the data range exactly once.

### 3.2 Per-chunk work

Each OpenMP iteration owns a private `Analyzer` and parses only its own byte
range:

```cpp
#pragma omp parallel for schedule(dynamic, 1) num_threads(threads)
for (long long index = 0; index < static_cast<long long>(chunks.size()); ++index) {
    auto analyzer = make_unique<Analyzer>(config);
    // parse this chunk into analyzer
    partial[index] = move(analyzer);
    ready[index].store(true, memory_order_release);
}
```

`schedule(dynamic, 1)` is used because injected anomaly bursts make some
chunks more expensive than others. Each chunk has its own severity/event
counters, per-IP timestamp vectors, restricted-resource timestamp vectors,
error-minute buckets and malformed samples. No mutable state is shared between
workers.

The parser logic is shared with the sequential build through
`parser_internal.hpp`. The CSV field parser, quote scanner, header mapping and
record parser, and the syslog record parser, are the same functions used by
`CsvParser` and `SyslogParser`. This avoids maintaining a second, subtly
different parser for parallel code.

### 3.3 Deterministic merge

After the parallel region, partial analyzers are merged in chunk order:

- scalar counters and severity/event arrays are summed;
- per-IP counters, first/last timestamps, timestamp vectors and restricted
  timestamp vectors are combined;
- error-minute buckets are summed;
- malformed samples are appended in file order until the first five are kept.

The detection rules are **not** run per chunk. They run once in
`Analyzer::finalize()` after the merge, so a burst or error-spike baseline that
crosses a chunk boundary is evaluated against the complete event history. The
existing finding sort then gives the same deterministic output as Phase 1.

The merge loop uses release/acquire flags for each completed chunk. The OpenMP
barrier already provides this ordering, but the explicit flags also make the
hand-off visible to ThreadSanitizer, which does not instrument libgomp's
barrier.

## 4. Correctness evidence

### 4.1 Integration tests

| Build | Result |
|---|---|
| Sequential (`build/log_analyzer`) | 25 passed, 0 failed |
| OpenMP (`build/log_analyzer_omp`) | 25 passed, 0 failed |
| Sequential + AddressSanitizer/UBSan | 25 passed, 0 failed |
| OpenMP + AddressSanitizer/UBSan | 25 passed, 0 failed |
| OpenMP + ThreadSanitizer | 25 passed, 0 failed |

### 4.2 Side-by-side comparison

`tests/compare_parallel.py` runs the sequential and OpenMP binaries on every
fixture, the sample inputs and a generated 100,000-record dataset. It compares:

- the complete JSON report with only the `timing` object removed;
- the CSV report with only `timing` rows removed;
- the text report with only the phase title and timing lines removed.

The matrix covers threads `1, 2, 4, 8`; boundary fixtures are additionally
forced through chunk sizes `1, 2, 4, 8 KiB`, and the 100,000-record dataset
through `64` and `256 KiB` chunks. Result:

```text
284 parallel comparisons passed, 0 failed
```

The new boundary fixtures are deliberately awkward:

- `boundary_multiline.csv` (31 KiB) contains quoted commas, escaped quotes and
  embedded newlines, repeated across many small chunks.
- `boundary_syslog.log` (85 KiB) mixes RFC 5424, RFC 3164, blank lines and
  malformed lines.

Both are compared against the sequential binary with chunk sizes small enough
to put boundaries inside the quoted and mixed-format regions. Additional edge
cases were checked manually with 1 KiB chunks: a BOM-prefixed headerless file,
a header-only file, a file of only blank lines, leading blank lines before the
header, a missing trailing newline, and a syslog file with leading/trailing
blanks.

## 5. Performance results

### 5.1 Method

- Datasets: `build/gen_dataset --seed 426`, 30-day span.
- One untimed warm-up run per configuration, then **5 measured runs**.
- All configurations for a dataset are interleaved run-by-run to reduce drift
  within the session.
- Internal time is the analyzer's own `processing_seconds`, excluding process
  start-up and report formatting.
- **End-to-end speedup** = sequential median / OpenMP median. The sequential
  build uses buffered `ifstream`, the OpenMP build uses `mmap`, so this ratio
  includes a different I/O path.
- **Scaling speedup** = OpenMP 1-thread median / OpenMP N-thread median. This
  uses the same parser and `mmap` path, so it is the baseline for parallel
  efficiency.
- **Scaling efficiency** = scaling speedup / threads. The 1-thread row is
  exactly 1.000 by construction.
- Medians are used instead of means; the tables also show the min-max spread.

The Phase 2 benchmark was captured in one clean-tree session on commit
`6ff4c70`. Full environment and per-run data are in
`results/phase2_environment.txt`, `results/phase2_openmp.md`,
`results/phase2_openmp.json` and `results/phase2_openmp.csv`.

### 5.2 Measured results

**100,000 records (7.4 MiB)**

| Configuration | Threads | Median internal (s) | Min-max (s) | Throughput (records/s) | End-to-end vs seq | Scaling vs OMP-1 | Scaling efficiency |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | 0.316 | 0.250-0.393 | 316,146 | 1.000 | - | - |
| OpenMP | 1 | 0.268 | 0.257-0.467 | 372,912 | 1.180 | 1.000 | 1.000 |
| OpenMP | 2 | 0.216 | 0.202-0.226 | 462,935 | 1.464 | 1.241 | 0.621 |
| OpenMP | 4 | 0.199 | 0.154-0.208 | 502,624 | 1.590 | 1.348 | 0.337 |
| OpenMP | 8 | 0.145 | 0.126-0.164 | 688,174 | 2.177 | 1.845 | 0.231 |

**1,000,000 records (73.8 MiB)**

| Configuration | Threads | Median internal (s) | Min-max (s) | Throughput (records/s) | End-to-end vs seq | Scaling vs OMP-1 | Scaling efficiency |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | 2.713 | 2.508-3.104 | 368,572 | 1.000 | - | - |
| OpenMP | 1 | 2.680 | 2.557-2.749 | 373,136 | 1.012 | 1.000 | 1.000 |
| OpenMP | 2 | 1.785 | 1.576-2.026 | 560,300 | 1.520 | 1.502 | 0.751 |
| OpenMP | 4 | 1.228 | 1.098-1.343 | 814,127 | 2.209 | 2.182 | 0.545 |
| OpenMP | 8 | 0.967 | 0.848-0.990 | 1,033,953 | 2.805 | 2.771 | 0.346 |

**5,000,000 records (368.9 MiB)**

| Configuration | Threads | Median internal (s) | Min-max (s) | Throughput (records/s) | End-to-end vs seq | Scaling vs OMP-1 | Scaling efficiency |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | 12.676 | 12.494-14.944 | 394,456 | 1.000 | - | - |
| OpenMP | 1 | 12.676 | 12.328-14.251 | 394,448 | 1.000 | 1.000 | 1.000 |
| OpenMP | 2 | 7.765 | 7.472-8.117 | 643,935 | 1.632 | 1.632 | 0.816 |
| OpenMP | 4 | 5.315 | 5.189-5.324 | 940,819 | 2.385 | 2.385 | 0.596 |
| OpenMP | 8 | 3.752 | 3.721-3.772 | 1,332,697 | 3.379 | 3.379 | 0.422 |

The 100,000-record run is short enough that scheduler noise is visible in the
min-max columns. Its end-to-end and scaling numbers should be read as a
small-workload result, not as a precise efficiency curve. The 1M and 5M
datasets are stable.

### 5.3 Chunk-size experiment

The same 5,000,000-record dataset was measured in a separate session with
explicit chunk sizes (3 runs after one warm-up, median internal time):

| Chunk size | 4 threads (s) | 4-thread throughput | 8 threads (s) | 8-thread throughput |
|---|---:|---:|---:|---:|
| Automatic (~12 MiB / ~6 MiB) | 5.437 | 919,570 | 4.620 | 1,082,234 |
| 256 KiB | 7.795 | 641,475 | 5.582 | 895,771 |
| 1 MiB | 6.071 | 823,530 | 5.240 | 954,140 |
| 4 MiB | 5.634 | 887,501 | 4.882 | 1,024,190 |
| 16 MiB | 6.298 | 793,905 | 4.596 | 1,087,970 |

Very small chunks are clearly counter-productive: 256 KiB creates thousands of
partial analyzers and makes the serial merge and allocator overhead visible.
Large chunks (4-16 MiB) and the automatic target are in the same range, which
is why the default uses a size floor rather than tiny work units. Because this
experiment was run separately, only comparisons within the table are meaningful,
not its absolute times against Section 5.2.

### 5.4 Cross-phase baseline discrepancy

The Phase 1 and Phase 2 benchmark files report very different sequential times:

| Dataset | Phase 1 reported (Nov 29) | Phase 2 sequential reported (Dec 5) | Apparent ratio |
|---|---:|---:|---:|
| 100,000 | 0.543 s | 0.316 s | 1.72x |
| 1,000,000 | 5.393 s | 2.713 s | 1.99x |
| 5,000,000 | 27.225 s | 12.676 s | 2.15x |

This is not a code optimization. To prove that, the actual `phase1` tag
was rebuilt in a separate worktree and measured back-to-back with
the current sequential binary on identical datasets, with the same compiler
flags and 5 runs after one warm-up:

| Dataset | Phase 1 recheck (Dec 6) | Current seq recheck (Dec 6) | Phase 1 / current | OpenMP-1 recheck | OMP-1 / current |
|---|---:|---:|---:|---:|---:|
| 100,000 | 0.418 s | 0.410 s | 1.020 | 0.454 s | 1.107 |
| 1,000,000 | 4.250 s | 4.203 s | 1.011 | 4.138 s | 0.984 |
| 5,000,000 | 26.216 s | 26.526 s | 0.988 | 25.094 s | 0.946 |

The Phase 1 and current sequential binaries agree within about 2% at every size.
At the same time, the current sequential binary took 12.676 s on the 5M dataset
on Dec 5 and 26.526 s on Dec 6, with no source change. The shared WSL2 host was
simply in a different performance state (CPU frequency/boost and contention).
The Phase 1 file was also captured on Nov 29 from the then-untracked working
tree before the Phase 1 commit existed; the committed Phase 1 code reproduces
it within host variance.

The recheck was generated at code commit `56246e8`; the later commit
`3c0ede4` only records the recheck output and documentation updates, so the
measured binaries are unchanged.

Consequences:

- Absolute times are **not** comparable across sessions on this machine.
- The Phase 2 speedups in Section 5.2 use sequential and OpenMP measurements
  taken in the same session, so the ratios remain valid.
- The Phase 1 baseline file remains the historical Phase 1 deliverable; it
  should not be mixed with Phase 2 absolute times.

The full recheck is in `results/phase1_vs_phase2_recheck.md` and
`results/phase1_vs_phase2_recheck.json`. It can be reproduced with
`make phase1-worktree` followed by `make recheck-baseline`.

### 5.5 One-thread OpenMP and efficiency above 1.0

The one-thread OpenMP row is occasionally faster than the sequential binary:
1.18x at 100K and 1.01x at 1M in the Dec 5 session. This is not super-linear
speedup and is not used as an efficiency baseline.

Two effects explain it:

- The sequential build uses buffered `ifstream`; the OpenMP build uses `mmap`.
  These are different I/O paths, so a one-thread comparison is not a pure
  same-code comparison.
- The 100,000-record run is only a few tenths of a second. Its sequential
  internal times ranged from 0.250 s to 0.393 s and its one-thread OpenMP times
  from 0.257 s to 0.467 s, so the 1.18x ratio is within run-to-run noise. The
  Dec 6 recheck measured OMP-1/sequential as 1.107, 0.984 and 0.946 at 100K, 1M
  and 5M; there is no consistent direction and no systematic one-thread
  advantage.

For this reason the report uses **OpenMP 1-thread as the scaling baseline**.
That row is exactly 1.000 by construction, and efficiency is computed from it.
The sequential comparison is still reported separately as the end-to-end
speedup a user would see when replacing the Phase 1 binary.

## 6. Correctness of the measured configurations

Every benchmark configuration reported the same valid-record, malformed-record
and finding counts as the sequential baseline. The benchmark harness aborts if
those counts differ. The full JSON/CSV/text comparison in Section 4.2 is the
stronger check: it compares every analytical field, not only the summary
counters.

## 7. Observed vs ideal behaviour

Ideal scaling on 8 threads would be 8.00x. The measured 5,000,000-record scaling
result is 3.38x at 8 threads, with the following pattern:

| Threads | Ideal speedup | Measured scaling | Scaling efficiency | End-to-end vs seq |
|---:|---:|---:|---:|---:|
| 1 | 1.00 | 1.00 | 1.00 | 1.00 |
| 2 | 2.00 | 1.63 | 0.82 | 1.63 |
| 4 | 4.00 | 2.39 | 0.60 | 2.39 |
| 8 | 8.00 | 3.38 | 0.42 | 3.38 |

At 1,000,000 records the 8-thread scaling is 2.77x (efficiency 0.346); at
100,000 records it is 1.85x (efficiency 0.231). The smaller the dataset, the
larger the fixed overhead relative to useful work.

The main reasons for the gap are:

1. **Only four physical cores.** The Ryzen 5 PRO 3500U has 4 cores and 8
   logical CPUs through SMT. The last four OpenMP threads share execution
   resources with the first four, so the 4-to-8-thread step gives much less
   than 2x.
2. **Branchy, allocation-heavy work.** CSV field splitting, timestamp parsing,
   string construction, `unordered_map` updates and timestamp-vector growth do
   not vectorise or scale like a dense floating-point loop. Memory traffic and
   allocator contention grow with thread count.
3. **Serial tail.** Boundary scanning, the final merge, `finalize()` and report
   writing are single-threaded. The merge concatenates per-IP timestamp
   vectors and re-sorts them during rule evaluation, so the tail grows with
   the number of chunks and with the number of distinct IPs.
4. **Small-dataset overhead.** At 100,000 records the whole run is only a few
   tenths of a second. Thread start-up, chunk planning and the merge are a
   larger fraction of total time, which explains the lower 8-thread scaling
   efficiency (0.23). Short-run noise also makes the 100K rows less stable.
5. **Baseline choice.** The sequential binary and the OpenMP binary use
   different input paths. That is why parallel efficiency is computed against
   the one-thread OpenMP build (same `mmap` path), while the sequential
   comparison is reported separately as end-to-end speedup.

The 2-thread result is the most efficient (0.82 at 5M records). The 4-thread
result is the best practical balance on this machine: 2.39x speedup with 0.60
efficiency. The 8-thread result still gives the lowest wall time, so it is the
right default for throughput even though its efficiency is lower.

## 8. Defense notes

These are the questions the implementation should be able to answer in a viva.

**Why `schedule(dynamic, 1)`?**

The generator injects anomaly bursts, so chunk parsing cost is uneven. A static
schedule can leave one thread with several expensive chunks while others idle.
Dynamic scheduling hands out the next chunk as soon as a worker finishes, which
keeps all workers busy near the end. One chunk per scheduling decision is
appropriate because there are only `threads * 8` chunks by default (clamped),
so scheduling overhead is negligible relative to parsing a chunk.

**How are CSV embedded newlines handled at chunk boundaries?**

One quote-state scan walks the mapped byte range and records a boundary only at
a newline outside quotes. Inside quotes, doubled quotes (`""`) are consumed as
an escaped quote. The chunk reader also keeps reading physical lines until the
quote closes, so a logical CSV record is never split. A boundary that would
fall inside a quoted field is moved forward to the next quote-closing newline.
`boundary_multiline.csv` and the 1-8 KiB forced chunk tests exercise this.

**Why are findings detected after merging rather than per chunk?**

All five rules are time-window rules. A failed-login burst, an error spike or a
restricted-resource burst can straddle a chunk boundary. Detecting per chunk
would miss cross-boundary patterns and could double-count findings at the
edges. Instead, each chunk contributes raw counters and timestamp vectors, and
`finalize()` runs the rules exactly once on the merged history. Findings are
then sorted deterministically, matching Phase 1.

**Why is speedup below ideal?**

The host has four physical cores and eight logical CPUs, so the 8-thread run
uses SMT. Parsing is branchy and allocation-heavy, with string construction and
`unordered_map` updates that do not vectorise. The boundary scan and the final
merge/finalisation are serial. The 8-thread result is still the fastest wall
time, but efficiency falls as threads increase.

**How was correctness across chunk boundaries verified?**

The OpenMP and sequential builds were compared field-by-field on every fixture
and a 100,000-record dataset, across threads 1/2/4/8 and forced chunk sizes as
small as 1 KiB. The comparison removes only timing fields from the JSON, CSV
and text reports. The boundary fixtures contain quoted commas, escaped quotes,
embedded newlines, mixed syslog formats, blank lines and malformed records.
The same 25 integration tests pass under AddressSanitizer/UBSan and
ThreadSanitizer for the OpenMP build.

**How is determinism guaranteed?**

Chunks are contiguous and merged in file order. Per-IP maps are merged by key,
timestamp vectors are concatenated, minute buckets are summed, and the rules
run once. The existing finding sort provides a stable order. Malformed samples
are kept in file order. The release/acquire per-chunk flags make the hand-off
explicit and keep ThreadSanitizer clean.

## 9. Reproducibility, packaging and exact commands

A clean checkout builds and runs with:

```bash
git clone https://github.com/BitR1ft/Parallel-Log-SIEM-Analytics.git
cd Parallel-Log-SIEM-Analytics
make -j4
make verify                 # 25 sequential + 25 OpenMP tests, then 284 comparisons
make benchmark-parallel     # 100K, 1M, 5M; threads 1,2,4,8; 5 runs
```

The datasets are generated deterministically with seed 426. Their SHA-256
checksums are in `results/phase2_dataset_checksums.txt`; regenerating the
100,000-record dataset produced a byte-identical file. The benchmark harness
records the machine, compiler, flags and Git commit in
`results/phase2_environment.txt`; the updated harness also records load average
and a CPU-state snapshot, visible in
`results/phase1_vs_phase2_recheck.md`.

The final archive was validated from a fresh extraction: `make -j4`,
`make test` (25/25), `make compare` (284/284) and sample runs all succeeded,
and the regenerated 100,000-record dataset matched the committed SHA-256.

The cross-phase check is reproducible too:

```bash
make phase1-worktree        # build the phase1 tag in /tmp/phase1-worktree
make recheck-baseline       # measure Phase 1 and current binaries in one session
```

If the metric aggregation changes but the per-run data is still valid, it can
be recomputed without rerunning the analyzer:

```bash
make recompute-parallel
```

Create a clean submission ZIP with:

```bash
make package
```

This writes `../Parallel-Log-SIEM-Analytics-submission.zip`, includes the Git
history by default, and excludes `build/`, `data/generated/`, Python caches,
object files and temporary results. Use `python3 scripts/package.py --no-git`
if the course does not want the history in the archive.

## 10. Limitations and next steps

- Absolute times vary by up to about 2x between sessions on the shared WSL2
  host. The report uses same-session ratios and the recheck in Section 5.4.
- The one-thread OpenMP build is not a pure Phase 1 baseline because it uses
  `mmap` instead of buffered `ifstream`. Scaling efficiency is therefore
  measured against OpenMP 1-thread; end-to-end speedup is reported separately.
- The serial boundary scan is O(file size). It is fast relative to parsing, but
  it is an Amdahl-law component and a candidate for a parallel or two-pass
  scheme later.
- The merge/finalisation tail is serial and keeps per-IP timestamp vectors in
  memory. Phase 3 (MPI) will need a deliberate strategy for variable-length
  per-IP state; the current `merge_from` design is a useful reference.
- CSV header detection remains heuristic and shared with Phase 1.
- Phase 3 will add MPI and compare process-level scaling against this OpenMP
  baseline. Phase 4 will combine MPI ranks with OpenMP threads.

## 11. AI assistance disclosure

In line with the course's academic-integrity guidance, the team discloses that
AI coding tools were used for code refactoring, benchmark automation, and
drafting/editing this report. The team reviewed the implementation, ran the
tests and benchmarks, and is responsible for the submitted code and claims.
Raw per-run measurements and environment metadata are committed so the results
can be reproduced and checked.

## 12. Quick verification commands

```bash
make -j4
make test                   # 25 tests against each binary
make compare                # 284 side-by-side report comparisons
make sanitize-test          # sequential ASan/UBSan
make sanitize-test-omp      # OpenMP ASan/UBSan
make tsan-test              # OpenMP ThreadSanitizer

./build/log_analyzer_omp data/sample.csv --threads 8 --quiet
./build/log_analyzer_omp data/generated/logs_5m.csv --threads 8 --chunk-kb 4096 --quiet
```
