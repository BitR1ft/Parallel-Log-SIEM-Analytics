# Phase 1 — Sequential Baseline

**Project:** Parallel Log and SIEM Analytics Engine  
**Course:** CS426 — Parallel and Distributed Computing  
**Phase:** 1 of 4 (sequential reference implementation)  
**Status:** implemented, tested and benchmarked in this repository

---

## 1. Purpose and scope

Phase 1 establishes a correct, reproducible single-threaded reference for the
later OpenMP, MPI and hybrid implementations. It is deliberately *not* a
parallel program: the production binary contains no OpenMP pragmas, no MPI
calls, no background threads and no asynchronous work.

The baseline must:

- stream CSV and a documented syslog subset without loading the whole file;
- survive malformed records, blank lines, quoted fields and invalid values;
- compute the statistics and five detection rules from the approved proposal;
- expose every rule threshold on the command line;
- emit text, CSV and JSON reports suitable for diffing between phases;
- include a deterministic dataset generator, integration tests and a benchmark
  harness so later speedups are measured against the same workload.

Out of scope for this phase: parallelism, distributed execution, real-time
ingestion, authentication, compressed inputs, a database backend, and
production-grade threat intelligence.

---

## 2. Environment used for verification

The measurements in this document were produced on the following machine.
`results/phase1_environment.txt` is regenerated automatically by the benchmark
harness.

| Item | Value |
|---|---|
| Host | WSL2 on Windows, Linux kernel 6.18.58.1-microsoft-standard-WSL2 |
| Distribution | Ubuntu 26.04.1 LTS |
| CPU | AMD Ryzen 5 PRO 3500U with Radeon Vega Mobile Gfx |
| Logical CPUs | 8 (4 cores, SMT) |
| Memory | 7,050,916 kB (~6.7 GiB) visible to WSL2 |
| Compiler | g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0 |
| Build flags | `-O2 -std=c++17 -Wall -Wextra -Wpedantic` |
| Python (tests/benchmarks) | 3.13.18 |

WSL2 is a shared, virtualised laptop environment. Absolute timings are not
portable; the harness should be re-run on the presentation machine.

---

## 3. Architecture

```text
argv ──► cli.cpp ──► parser factory (parser.cpp)
                         │
             ┌───────────┴────────────┐
             ▼                        ▼
      parser_csv.cpp           parser_syslog.cpp
             │                        │
             └───────────┬────────────┘
                         ▼
                    analyzer.cpp
       statistics + per-IP timestamp vectors
                         │
                         ▼
                    report.cpp
             text / tidy CSV / JSON
```

The parser is a pull-based stream: the driver calls `next()` until `Eof`. A
`ParseResult` is either `Ok`, `Malformed`, `Blank` or `Eof`. The analyzer never
sees raw bytes, so the CSV and syslog paths share all statistics and rules.

### Source map

| Path | Responsibility |
|---|---|
| `include/log_analyzer/types.hpp` | records, enums, findings, shared helper declarations |
| `include/log_analyzer/config.hpp` | all rule thresholds and enable flags |
| `include/log_analyzer/parser.hpp` | parser interface and factory |
| `include/log_analyzer/analyzer.hpp` | statistics/rules interface |
| `include/log_analyzer/report.hpp` | report interface |
| `include/log_analyzer/cli.hpp` | command-line options |
| `src/util.cpp` | timestamp, IP, severity and event classification |
| `src/parser_csv.cpp` | streaming CSV parser |
| `src/parser_syslog.cpp` | RFC 5424 / RFC 3164 subset parser |
| `src/parser.cpp` | format detection and factory |
| `src/analyzer.cpp` | statistics, sliding windows, all five rules |
| `src/report.cpp` | text, CSV and JSON writers |
| `src/cli.cpp` | argument parsing and validation |
| `src/main.cpp` | single-threaded driver and internal timing |
| `tools/gen_dataset.cpp` | deterministic synthetic dataset generator |
| `tests/run_tests.py` | 25 end-to-end integration tests |
| `scripts/benchmark.py` | warm-up/median benchmark harness |

### Timing definitions

- **Processing time** (`processing_seconds`): analyzer's `steady_clock` from
  immediately before parser creation to immediately after finalisation. It
  includes file I/O, parsing, statistics and rule evaluation, but not process
  start-up or report writing.
- **Total time** (`total_seconds`): from process start to the end of analysis.
- **Wall time** (benchmark): external `perf_counter` around the whole process,
  including start-up and the one-line `--quiet` output.
- **Throughput**: valid records divided by processing time.

Reports include these fields so the benchmark can cross-check external and
internal measurements.

---

## 4. Input formats

### 4.1 CSV schema

The canonical column order is:

```text
timestamp,source_ip,event_type,severity,user,message,resource,status
```

| Column | Required | Meaning / accepted aliases |
|---|---|---|
| `timestamp` | yes | ISO-8601 or Unix epoch; aliases `time`, `event_time`, `@timestamp`, `ts`, `datetime`, `date_time` |
| `source_ip` | no | IPv4 or IPv6; aliases `src_ip`, `ip`, `source_address`, `src`, `client_ip`, `remote_ip`, `address`; empty is allowed |
| `event_type` | yes | category text; aliases `event`, `type`, `action`, `event_name`, `activity` |
| `severity` | yes | `DEBUG`, `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` and common synonyms; aliases `level`, `sev`, `priority`, `loglevel`, `log_level` |
| `user` | no | aliases `username`, `account`, `user_name`, `actor` |
| `message` | no | aliases `msg`, `description`, `detail`, `details`, `text` |
| `resource` | no | aliases `target`, `object`, `path`, `url`, `file`, `endpoint`; if empty, a path-looking token in `message` is used |
| `status` | no | aliases `status`, `result`, `outcome`, `disposition`; used for success/failure classification |

Rules for CSV handling:

- The first non-blank logical line is treated as a header when it contains a
  recognised timestamp column and at least three recognised column names.
  Columns may be reordered; unknown columns are ignored.
- If the first line is not a header, the positional schema above is used.
  At least four fields are required; missing optional fields are empty.
- Quoted fields support commas, doubled quotes (`""`), and embedded newlines.
  A UTF-8 BOM and CRLF line endings are accepted.
- Rows with fewer fields than the required timestamp/event/severity columns
  are malformed. Extra fields beyond the header are ignored.
- A header that does not identify timestamp, event type and severity is a
  fatal input error (exit code 1), because the file cannot be interpreted.
- Malformed records are counted and sampled (first five reasons); they never
  abort the run. Blank lines are counted separately and are not malformed.

### 4.2 Timestamps

Accepted forms include:

```text
2026-01-15T09:00:00Z
2026-01-15 09:00:00
2026-01-15T09:00:00.123Z      (fraction truncated to whole seconds)
2026-01-15T09:00:00+05:00
2026-01-15T09:00:00 UTC
2026/01/15 09:00:00
1768467600                     (10-digit Unix seconds)
1768467600123                  (13-digit Unix milliseconds)
@1768467600                    (explicit Unix seconds)
```

All timestamps are normalised to UTC epoch seconds. Calendar validation rejects
impossible dates (for example 31 February) and out-of-range clock values.
The RFC 3164 syslog format has no year; it uses `--reference-year`, defaulting
to the current UTC year.

### 4.3 Syslog subset

Input format is selected by `--input-format`, otherwise by extension
(`.csv` → CSV, `.log`/`.syslog` → syslog), otherwise by inspecting the first
non-blank line. Two forms are supported:

**RFC 5424**

```text
<PRI>1 TIMESTAMP HOST APP PROCID MSGID STRUCTURED-DATA MSG
```

- `<PRI>` is optional; when present, severity comes from `PRI % 8`.
- Timestamp is required and must not be `-`.
- Structured data may be `-` or one or more `[...]` blocks (with backslash
  escapes). The message is the remaining text.
- `HOST` is used as the source IP when it is an IP literal; otherwise an IPv4
  address is extracted from the message when present. No address is invented.

**RFC 3164**

```text
[<PRI>]Mmm dd HH:MM:SS HOST TAG: MSG
```

- The year comes from `--reference-year`; the timezone is treated as UTC.
- `HOST` and message extraction follow the same rules as RFC 5424.
- Priority mapping: 0–2 → `CRITICAL`, 3 → `HIGH`, 4 → `MEDIUM`, 5–6 → `INFO`,
  7 → `DEBUG`. Without a priority, severity is inferred from the message.

The parser extracts event type, user and resource from the message using the
same heuristic classifier as CSV. A syslog line without a valid timestamp or
priority structure is malformed. This is intentionally a documented subset,
not a complete syslog implementation.

### 4.4 Event classification

`event_type` and `status` are matched case-insensitively against keyword
families: login/auth/signin, logout, access/authorisation, firewall/iptables,
file/read/write, privilege/sudo, error/exception, warning, system/service,
and informational/audit. If those fields do not decide the category, the
message is inspected for phrases such as `failed password`, `login success`,
`access denied`, `firewall deny`, `error`, and `systemd`. Unmatched records
remain valid and are reported as `OTHER`; an unrecognised severity becomes
`UNKNOWN`. Both cases are counted separately, not treated as malformed.

---

## 5. Statistics and detection rules

### 5.1 Statistics

Every valid record contributes to:

- total records read, valid records, malformed records and blank lines;
- severity counts for seven levels (`DEBUG`, `INFO`, `LOW`, `MEDIUM`, `HIGH`,
  `CRITICAL`, `UNKNOWN`);
- event-type counts for fourteen categories;
- unknown-severity and unknown-event-type record counts;
- unique non-empty source IPs;
- per-IP total events, failed logins, access-denied events, restricted-resource
  attempts, off-hours events, first-seen and last-seen timestamps;
- rule-matched event count (sum of the event counts of all findings; an event
  can contribute to more than one finding);
- processing time and throughput.

### 5.2 Rules

All thresholds are configurable. Defaults are shown in the CLI table below.

| Rule | Default | Semantics |
|---|---|---|
| Repeated failed logins | `> 5` failed logins per IP in `300 s` | Timestamps for failed-login events are sorted per IP. Consecutive events separated by more than the window start a new burst. Within each burst, the maximum count in any sliding window is computed. A finding is emitted when that maximum is strictly greater than the threshold. One finding per burst. |
| High event rate | `> 100` events per IP in `60 s` | Same burst/sliding-window algorithm over *all* events for the IP, not just failures. One finding per burst. |
| Error spike | `>= 10` errors in a minute and `>= 2.0×` the previous 5-minute average | Error events (event type `ERROR` or severity `CRITICAL`) are bucketed into UTC minutes. Missing baseline minutes count as zero. The finding is global (`source_ip` empty), with the minute's count and window. If the baseline is zero, any qualifying minute is a spike. |
| Restricted resources | `> 3` attempts per IP per prefix in `300 s` | A resource matches when it starts with `/admin`, `/root`, `/etc/shadow` or `/wp-admin` (configurable/additive, or cleared). Timestamps are kept per IP and prefix; the same burst algorithm applies. One finding per prefix per burst. |
| Non-working hours | `>= 5` off-hours events per IP | Working time is UTC, default Monday–Friday 08:00–18:00. Every event outside that calendar is counted per IP; one finding per IP if the total reaches the threshold. This rule is total-based rather than window-based. |

Important details:

- Window boundaries are inclusive: events exactly `window` seconds apart are
  in the same burst.
- The burst splitter only separates bursts when the gap between *consecutive*
  events exceeds the window; it does not reset at clock-minute boundaries.
- Findings are sorted deterministically by rule, IP, resource, window start and
  event count.
- These are indicators for review, not proof of compromise.

---

## 6. Command-line interface

```text
Usage: ./build/log_analyzer <input-file> [options]
```

| Option | Default | Purpose |
|---|---|---|
| `--input-format auto\|csv\|syslog` | `auto` | Override format detection |
| `--format text\|csv\|json` | `text` | Report format; `--output *.csv`/`*.json` infers it |
| `--output FILE` | stdout | Write the report to a file |
| `--reference-year YYYY` | current UTC year | Year for RFC 3164 syslog |
| `--quiet` | off | One-line summary only (used by benchmarks) |
| `--failed-threshold N` | 5 | Failed logins per IP |
| `--failed-window SEC` | 300 | Failed-login window |
| `--rate-threshold N` | 100 | Events per IP |
| `--rate-window SEC` | 60 | Event-rate window |
| `--restricted PREFIX` | defaults above | Add a restricted prefix (repeatable) |
| `--clear-restricted` | off | Remove all default prefixes |
| `--restricted-threshold N` | 3 | Attempts per IP/prefix |
| `--restricted-window SEC` | 300 | Restricted-attempt window |
| `--error-min N` | 10 | Minimum errors in a minute |
| `--error-multiplier X` | 2.0 | Spike multiplier |
| `--error-baseline N` | 5 | Previous minutes in the baseline |
| `--work-hours HH:MM-HH:MM\|off` | `08:00-18:00` | UTC working hours |
| `--work-days LIST` | `1-5` | ISO weekdays (`1` = Monday) |
| `--nonworking-threshold N` | 5 | Off-hours events per IP |
| `--disable-rule NAME` | none | `failed_login`, `high_rate`, `error_spike`, `restricted`, `nonworking` |
| `--top N` | 10 | IP rows in the text report; `0` = all |
| `--help`, `--version` | — | Usage / version |

Exit codes: `0` success, `1` input/output error, `2` invalid command line.

### Examples

```bash
# Human-readable report
./build/log_analyzer data/sample.csv

# JSON report to a file
./build/log_analyzer data/sample.csv --format json --output report.json

# Syslog with a fixed RFC 3164 year
./build/log_analyzer data/sample_syslog.log --reference-year 2026

# Stricter rules and no off-hours rule
./build/log_analyzer logs.csv \
  --failed-threshold 3 --rate-threshold 50 \
  --disable-rule nonworking

# Machine-readable one-line timing
./build/log_analyzer logs.csv --quiet
```

---

## 7. Build, test and benchmark

### Build

```bash
make -j4
```

Produces `build/log_analyzer` and `build/gen_dataset`.

### Tests

```bash
make test
# or
python3 tests/run_tests.py
```

The suite executes the real binary against hand-checked fixtures and checks
JSON/CSV output, exit codes, rule windows, malformed input, quoted CSV,
header mapping, syslog parsing, IPv6, determinism and the generator. Current
result: **25 passed, 0 failed**.

Sanitizer build:

```bash
make sanitize-test
```

This builds with AddressSanitizer + UndefinedBehaviorSanitizer and runs the
same 25 tests. The source has also been exercised manually under the sanitizer
build with the sample CSV, quoted CSV, malformed CSV and syslog inputs.

### Deterministic datasets

```bash
./build/gen_dataset --records 1000000 --seed 426 \
  --output data/generated/logs_1m.csv
```

The generator injects known anomaly bursts (failed logins, high event rate,
error spike, restricted resources, off-hours activity) and fills the rest with
seeded synthetic events. The same seed produces byte-identical output. It is a
separate binary, so dataset generation is never included in analyzer timings.

### Benchmark

```bash
make benchmark
# quick: 100k + 1M, three runs
make benchmark-quick
```

The harness:

1. generates missing datasets with seed 426 (or regenerates with
   `--regenerate`);
2. performs one untimed warm-up run per dataset to populate the page cache;
3. performs five measured runs by default;
4. records external wall time and the analyzer's internal processing time;
5. reports medians, minima and maxima, throughput and input rate;
6. writes `results/phase1_runs.csv`, `results/phase1_baseline.csv`,
   `results/phase1_baseline.md`, `results/phase1_baseline.json` and
   `results/phase1_environment.txt`.

Example custom run:

```bash
python3 scripts/benchmark.py --records 100000,1000000,5000000,10000000 \
  --runs 5 --warmups 1
```

Both targets write into `results/`; pass `--results-dir` to keep a scratch run
separate from the committed Phase 1 artifacts.

---

## 8. Measured results

<!-- BENCHMARK_RESULTS -->

---

## 9. Performance analysis

The baseline is I/O- and parsing-bound. Each record is split into fields, each
field is trimmed and classified, timestamps are parsed with hand-written
calendar arithmetic, and every valid IP keeps a vector of all its event
timestamps for the window rules. Finalisation sorts those vectors per IP and
scans them once per rule.

Consequences:

- Runtime grows approximately linearly with record count; the four measured
  sizes demonstrate that trend.
- The 10M workload is still far below available memory, but memory grows with
  the number of retained timestamps (8 bytes each plus vector overhead) and
  per-IP maps. Streaming alone does not bound memory, because the rules need
  history; a future online window implementation could evict old timestamps.
- Parsing and string allocation dominate; the rules themselves are a smaller
  share because each timestamp vector is sorted once and scanned a few times.
- A single-threaded baseline is expected to scale with cores only after the
  parser is partitioned. File I/O and page-cache behaviour set a ceiling that
  parallel phases must measure, not assume.

These results are the reference for speedup, efficiency and scalability in the
later phases. No speedup is claimed for Phase 1.

---

## 10. Refined parallelisation plan

The original proposal's three parallel phases remain appropriate. Phase 1
clarifies the concrete engineering work needed.

### 10.1 Common partitioning strategy

Partition the input by byte ranges, not by lines guessed from a fixed record
count:

1. Rank/thread 0 determines file size and computes candidate boundaries.
2. Each boundary is advanced to the start of the next complete record. For
   newline-delimited syslog this is the next `\n`. For CSV, the splitter must
   track quote state so a newline inside a quoted field is not treated as a
   record boundary; an unterminated quote at a boundary means the boundary is
   moved forward until the quote closes or EOF is reached.
3. The CSV header is read once and passed to every worker. A worker whose
   range begins in the middle of a record skips to the first record start; a
   worker whose range ends mid-record stops before it, leaving the record to
   the next worker. A final adjustment prevents gaps and overlaps.
4. Each worker runs the existing parser/analyzer logic on its own range and
   produces partial statistics, per-IP state, minute buckets and findings.
5. Partial results are merged deterministically.

This preserves the Phase 1 parser semantics instead of inventing a second,
subtly different parser for parallel code.

### 10.2 Phase 2 — OpenMP (implemented)

The implementation follows 10.1 with these concrete choices:

- The input is mapped read-only with `mmap`; every worker reads the same bytes
  without reopening the file. This replaced the earlier per-thread `ifstream`
  idea because it removes duplicated read buffers and keeps chunk offsets
  explicit.
- CSV boundaries are found by one quote-state scan over the data range. The
  scan handles doubled quotes and embedded newlines exactly like the
  sequential logical-line reader. Syslog boundaries are the next `\n`.
- The CSV header and `CsvSchema` are built once by the main thread. Leading
  blank lines before the header are counted by the main thread; all other
  blank lines are counted by the chunk that contains them.
- `#pragma omp parallel for schedule(dynamic, 1)` is used over chunks. The
  automatic target is `threads * 8` chunks, clamped to 256 KiB - 16 MiB and
  capped at 65,536 chunks; `--chunk-kb N` overrides it.
- Each chunk owns a private `Analyzer`. `Analyzer::merge_from` sums counters
  and arrays, merges per-IP counters and timestamp vectors, sums error-minute
  buckets and appends malformed samples in file order. Detection runs once in
  `finalize()` after the merge, so cross-chunk bursts and baselines are
  preserved.
- The merge loop uses per-chunk release/acquire flags. The OpenMP barrier
  already orders the hand-off; the flags also make it visible to
  ThreadSanitizer, which does not instrument libgomp's barrier.
- Shared parser code lives in `parser_internal.hpp` and is used by both the
  sequential parsers and the parallel chunk readers, preventing semantic drift.
- The sequential and OpenMP binaries are separate targets
  (`build/log_analyzer` and `build/log_analyzer_omp`); `--threads` and
  `--chunk-kb` are accepted only by the OpenMP build.

Measured results for 1, 2, 4 and 8 threads, the chunk-size experiment, and the
observed-vs-ideal discussion are in `docs/phase2_report.md`. The main result on
5,000,000 records is 3.34x speedup at 8 threads (efficiency 0.42) on the
4-core / 8-thread host.

Key risks that materialised: CSV multiline boundary handling (covered by
dedicated fixtures), load imbalance from injected anomaly bursts (dynamic
scheduling helps), memory bandwidth, and the serial merge/finalisation tail
(the dominant reason efficiency falls at 8 threads).

### 10.3 Phase 3 — MPI

- Rank 0 computes byte ranges and broadcasts them; every rank opens the file
  independently and seeks to its range (or uses `MPI_File_read_at`).
- Each rank parses and aggregates locally, then contributes fixed-size arrays
  (severity, event type, malformed/blank counts) via `MPI_Allreduce` with
  `MPI_SUM`.
- Per-IP state is variable-length. Options: gather serialised per-IP records to
  rank 0, or use `MPI_Alltoallv` to shard IPs by hash so each rank owns a
  subset, followed by a final gather of summaries/findings. The simpler gather
  is acceptable at the measured IP cardinality; the sharded design is the
  scalability path.
- Error-spike minute buckets are merged globally before detection, otherwise
  a spike split across ranks would be missed. Alternatively, each rank sends
  its minute buckets and rank 0 evaluates the global series.
- Findings can be generated locally and merged, but duplicate burst boundaries
  across adjacent ranges must be prevented by the range adjustment; the safer
  first implementation merges raw per-IP timestamp vectors and runs the
  existing rules once on rank 0.
- Rank 0 writes the report; use `MPI_Barrier` before timing stops so all ranks
  are included in the measured region.
- Measure 1, 2 and 4 ranks (the host has 4 physical cores), plus oversubscribed
  runs only for diagnosis. Report speedup, efficiency and communication share.

Key risks: gathering all timestamps can become a bottleneck; rank 0 becomes a
serial tail; WSL2 networking is not representative of a cluster; process
start-up and filesystem contention affect small datasets.

### 10.4 Phase 4 — Hybrid MPI + OpenMP

- Use one MPI rank per NUMA node/socket or per available core group, with
  OpenMP threads inside each rank. On the 4-core host, likely configurations
  are 2 ranks × 2 threads and 1 rank × 4 threads; oversubscription should be
  measured and reported, not assumed beneficial.
- Partition the file at the MPI level, then sub-partition each rank's range
  across threads with the same quote-aware boundary logic.
- Reduce thread-local accumulators within a rank, then MPI-reduce across
  ranks. Keep the global error-spike merge at the MPI level.
- Pin threads/ranks where the environment allows; WSL2 pinning may be limited,
  so record whether pinning was actually applied.
- Compare all configurations against the same Phase 1 JSON reports (ignoring
  timing) and against the same benchmark harness.

### 10.5 Correctness and evaluation checklist

- Byte-identical analytical JSON/CSV between Phase 1 and each parallel version,
  with timing fields excluded.
- Same malformed-record count and samples, including boundaries between
  chunks; add fixtures with quoted newlines and malformed rows at chunk edges.
- Same unique-IP count and per-IP counters after reduction.
- Same findings, windows and ordering; test a burst that straddles two chunks.
- Same error-spike result when a minute is split across ranks.
- No data races: run ThreadSanitizer for OpenMP where practical; run the
  integration suite under each build.
- Record wall time, internal time, speedup, efficiency, memory and CPU
  utilisation; use at least 5 runs and medians, as in Phase 1.
- Report negative or flat scaling honestly (I/O ceiling, serial merge, WSL2
  noise) rather than selecting the best single run.

---

## 11. Limitations

- Single-threaded by design; no parallel speedup in this phase.
- All per-IP timestamps are retained until finalisation, so memory grows with
  input size. This is acceptable for the measured datasets but should be
  revisited for much larger streams.
- CSV header detection is heuristic. A malformed first line may be treated as
  data, and a header missing required columns is a fatal error.
- Event classification is keyword-based, not a full taxonomy or ML model.
- Syslog support is the documented RFC 5424/RFC 3164 subset; vendor-specific
  formats, RFC 3164 year inference across New Year, and non-UTC log sources
  are not modelled beyond the `--reference-year` option.
- Working hours are UTC only; local timezone conversion is not implemented.
- The error-spike baseline treats absent minutes as zero and has no seasonal
  adjustment.
- Reports include timing fields, so full-file diffs must exclude them.
- The benchmark host is a shared WSL2 laptop; results are indicative, not a
  controlled cluster measurement.
- The proposal's 20M-record stress level is deferred to the parallel phases;
  Phase 1 measured up to 10M, which already takes about a minute per run.
- No compressed input, incremental tailing, database output or authentication.

---

## 12. AI-assistance disclosure

This phase was implemented with AI assistance (an AI coding agent) for code
generation, test construction, documentation drafting and benchmark harness
development. All reported timings were produced by executing the code in the
environment above; no timing values were invented. The team should review the
implementation, rerun the tests and benchmarks on its own hardware, and adapt
the documentation before submission.

---

## 13. Reproducibility checklist

```bash
make clean
make -j4
make test                 # 25 passed, 0 failed
make sanitize-test        # ASan + UBSan, same suite
make benchmark            # regenerates missing datasets, 5 measured runs
```

Artifacts:

- `results/phase1_baseline.csv` — summary table;
- `results/phase1_runs.csv` — raw observations;
- `results/phase1_baseline.md` — generated report with environment;
- `results/phase1_baseline.json` — machine-readable summary and observations;
- `results/phase1_environment.txt` — captured host/build metadata.
