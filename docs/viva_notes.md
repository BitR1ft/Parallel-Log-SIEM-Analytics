# Viva notes

These notes are for the 5-8 minute individual viva. They assume the repository
is already built and the demo evidence is committed. The goal is to explain the
project clearly, show real evidence, and answer questions without claiming more
than the measurements support.

## 1. Thirty-second pitch

"We built a log and SIEM analytics engine in C++17. It reads CSV or syslog
files, computes security statistics and applies five time-window detection
rules. We wrote four versions: a sequential baseline, an OpenMP version, a pure
MPI version, and a hybrid MPI + OpenMP version. All four produce the same
analytical output. On 5,000,000 records the best measured speedup was about
3.1x in the final same-session demo and 3.67x in the Phase 3 benchmark. The
speedup is limited by four physical cores, SMT, the serial boundary scan,
centralized reduction and memory bandwidth. The repository has four commits per
phase and a tag at the end of each phase."

## 2. Suggested timing (8 minutes)

| Time | Content |
|---|---|
| 0:00-0:40 | Problem, objectives, what was delivered |
| 0:40-1:30 | Background: ELK, Splunk, Wazuh, Drain; why our scope is smaller |
| 1:30-2:40 | Architecture: input/planning, four execution paths, merge, rules, report |
| 2:40-3:40 | Phase 1 and Phase 2: sequential contract, chunk boundaries, OpenMP |
| 3:40-4:40 | Phase 3: MPI plan broadcast, state transfer, rank-0 reduction, hybrid |
| 4:40-5:50 | Testing and measured results: 25 tests, 284 + 592 comparisons, speedups |
| 5:50-6:50 | Live or recorded demo: sequential versus hybrid on the same file |
| 6:50-7:30 | Challenges, limitations, future work |
| 7:30-8:00 | Conclusion and one lesson learned |

If the examiner asks a deep question early, answer it and then return to the
nearest checkpoint. Do not rush the correctness evidence: it is the strongest
part of the project.

## 3. The four phases in one line each

| Phase | Tag | What we actually did |
|---|---|---|
| 1 | `phase1` | Sequential streaming analyzer: CSV and syslog parsing, five rules, text/CSV/JSON reports, CLI, 25 tests, deterministic dataset generator, baseline benchmark. |
| 2 | `phase2` | OpenMP version: mmap the file, scan complete-record boundaries, private analyzer per chunk, dynamic schedule, deterministic merge in file order, 284 comparisons, scaling benchmark. |
| 3 | `phase3` | Shared chunk planner, pure MPI and hybrid builds. Rank 0 broadcasts the plan, each rank parses a contiguous block, non-root states are serialized and sent to rank 0, rank 0 merges in rank order and runs `finalize()` once. 592 comparisons and strong/weak/hybrid benchmarks. |
| 4 | `phase4-final` | Same-session demo harness, final report and PDF, runbook, viva notes, final verification and submission package. |

Phases 1-3 each have exactly four commits. Phase 4 also has four commits. The
tags are annotated release points, not just the last random commit.

## 4. Architecture in one breath

Input file -> CLI and configuration -> format detection and CSV header
inspection -> quote-aware boundary scan and chunk plan -> one of four execution
drivers (sequential, OpenMP, MPI, hybrid) -> private per-chunk analyzer state ->
deterministic merge -> `finalize()` runs the five rules once -> text/CSV/JSON
report.

The important design choices:

- Chunks are complete records, not arbitrary lines. CSV cuts advance past
  quoted newlines and doubled quotes.
- Workers never share mutable analyzer state. Each chunk has a private
  `Analyzer`; the merge combines counters, maps and timestamp vectors.
- Findings are computed after the merge, not per chunk or per rank. A burst
  that crosses a boundary is therefore handled correctly.
- The MPI reduction is centralized on rank 0 and merges states in rank order.
  This is simple to reason about and deterministic; the cost is a serial tail.

## 5. Numbers to remember

### Phase 2, 5,000,000 records, medians of 5 runs

| Configuration | Internal (s) | Speedup vs sequential |
|---|---:|---:|
| Sequential | 12.676 | 1.000 |
| OpenMP 2 | 7.765 | 1.632 |
| OpenMP 4 | 5.315 | 2.385 |
| OpenMP 8 | 3.752 | 3.379 |

### Phase 3, 5,000,000 records, medians of 5 runs

| Configuration | Workers | Internal (s) | Speedup vs MPI-1 |
|---|---:|---:|---:|
| MPI 1 | 1 | 27.058 | 1.000 |
| MPI 2 | 2 | 14.170 | 1.909 |
| MPI 4 | 4 | 8.338 | 3.245 |
| MPI 8 | 8 | 8.115 | 3.334 |
| Hybrid 2x2 | 4 | 8.993 | 3.009 |
| Hybrid 4x2 | 8 | 7.374 | 3.669 |
| Hybrid 2x4 | 8 | 8.178 | 3.308 |
| OpenMP 4 | 4 | 10.773 | 2.512 |
| OpenMP 8 | 8 | 9.073 | 2.982 |

Weak scaling at 500,000 records per rank: MPI efficiency 1.000, 0.802, 0.474,
0.284 at 1, 2, 4 and 8 ranks. Hybrid efficiency 1.000, 0.664, 0.382 at 1x2, 2x2
and 4x2.

### Phase 4 same-session demo, 5,000,000 records, 3 runs

| Configuration | Workers | Median (s) | Speedup |
|---|---:|---:|---:|
| Sequential | 1 | 21.632 | 1.000 |
| OpenMP 2 | 2 | 11.265 | 1.920 |
| OpenMP 4 | 4 | 7.718 | 2.803 |
| OpenMP 8 | 8 | 11.944 | 1.811 |
| MPI 2 | 2 | 15.136 | 1.429 |
| MPI 4 | 4 | 8.897 | 2.432 |
| MPI 8 | 8 | 7.427 | 2.913 |
| Hybrid 2x4 | 8 | 6.980 | 3.099 |

Say "about 3.1x in the demo" or "3.10x". Do not round it up to 3.2x or 4x.
Mention that the demo's OpenMP-8 row was noisy: its three runs were 14.098,
11.944 and 5.025 seconds, so the median landed high. We kept all runs. The
5-run Phase 2 campaign in a calmer session measured 3.38x at eight threads.

### Test counts

- 25 integration tests per build.
- 284 OpenMP comparisons (fixtures, sample files, 100K dataset; threads
  1/2/4/8; forced small chunks).
- 592 MPI/hybrid comparisons (ranks 1/2/4/8 and hybrid 1x4, 2x2, 4x2, 2x4).
- All sanitizer targets: 25/25 each.

## 6. Why the speedup is not linear

Three honest reasons:

1. **Hardware.** The laptop has four physical cores and eight logical CPUs.
   Eight workers share four cores through SMT. The parser is branchy and does
   string allocation and hash-map updates, so it does not vectorise like a
   dense numeric loop.
2. **Serial work.** Rank 0 scans the file to build the chunk plan. The final
   merge and `finalize()` are serial. MPI state serialization and `mpirun`
   start-up add fixed cost.
3. **Memory.** All workers read the same file and build per-IP timestamp
   vectors. At eight workers the memory system becomes a shared bottleneck.

This is why we report measured medians and min-max ranges instead of claiming
an ideal 8x. The report also explains the Karp-Flatt serial fraction: it grows
as workers are added, which matches the observed flattening.

## 7. Demo plan

### Before the viva

```bash
make -j4
make demo            # 5M, 3 runs; writes the committed evidence
make report          # rebuild the PDF if needed
ls -lh results/phase4_demo.* docs/final_report.pdf
```

`make demo` can take several minutes. If time is short, run `make demo-quick`
instead, but keep the committed 5M evidence for the measured table.

### Live demonstration (about 60-90 seconds)

Use a 1M dataset so the commands finish quickly:

```bash
./build/log_analyzer data/generated/logs_1m.csv --quiet
OMP_NUM_THREADS=4 mpirun -n 2 -bind-to none \
    ./build/log_analyzer_hybrid data/generated/logs_1m.csv --threads 4 --quiet
```

Read the `processing_seconds` values and divide them. The hybrid run uses eight
workers (2 ranks x 4 threads). In the Phase 3 session the 1M times were 6.098 s
sequential and 1.849 s hybrid, about 3.3x. The live session will differ; quote
the ratio from the two lines printed in front of the examiner.

If MPI fails, fall back to the OpenMP comparison:

```bash
./build/log_analyzer data/generated/logs_1m.csv --quiet
./build/log_analyzer_omp data/generated/logs_1m.csv --quiet --threads 4
```

Then show the committed 5M table and the JSON. Never read a speedup from a
different session and present it as the live one.

### What to point at on screen

1. `results/phase4_demo.md` - the same-session table.
2. `results/phase4_demo.json` - the raw runs, min-max and environment.
3. `docs/final_report.pdf` - the eight-section report and the architecture
   figure.
4. `git log --oneline --decorate --graph` - four commits per phase and tags.

## 8. Likely questions and short answers

**What is the project in one sentence?**
A parallel batch log analyzer that applies five security rules to large CSV or
syslog files and produces identical reports from sequential, OpenMP, MPI and
hybrid builds.

**Why did you write it in C++?**
We wanted direct control over parsing, memory and process behaviour, and no
managed-runtime overhead in the measurements. C++17 also gave us OpenMP and
MPI without extra libraries.

**What exactly does Phase 1 deliver?**
The reference implementation and the contract: parsers, rules, report formats,
CLI, 25 tests, dataset generator and the baseline benchmark. Every later phase
must match its analytical output.

**What exactly does Phase 2 deliver?**
The OpenMP driver. It maps the file, builds complete-record chunks, gives each
chunk a private analyzer, runs chunks with `schedule(dynamic,1)`, merges in file
order and then runs the rules once.

**What exactly does Phase 3 deliver?**
The shared chunk planner plus pure MPI and hybrid. Rank 0 plans and broadcasts;
each rank parses a contiguous block; non-root ranks serialize their state and
send it to rank 0; rank 0 merges in rank order and finalizes. The hybrid build
adds an OpenMP loop inside each rank and merges local chunks first.

**What does Phase 4 deliver?**
The same-session demo, the final PDF report, the runbook, the viva notes, the
final verification capture and the submission package.

**How do you stop a CSV record from being split across chunks?**
A boundary scan tracks quote state, including doubled quotes and embedded
newlines. A candidate cut is moved forward to the next newline outside a quoted
field. The same scanner is shared by OpenMP, MPI and hybrid.

**How do you stop a finding from being missed at a boundary?**
Workers produce raw analyzer state, not findings. The states are merged and
`finalize()` runs the five rules once on the complete history. A failed-login
burst that spans two chunks is still counted.

**How is the output deterministic?**
Chunks are contiguous and merged in file order. MPI states are merged in rank
order. Per-IP maps are ordered, and findings are sorted in a fixed order. The
comparison harness checks the whole report with only timing fields removed.

**Why not one shared analyzer with locks?**
Every record updates counters and maps, so lock traffic would dominate. Private
analyzers avoid synchronization during parsing; the price is a merge at the end.

**Why centralize the MPI reduction on rank 0?**
It gives one deterministic merge order and one place to run `finalize()`. A tree
reduction could reduce the tail, but it complicates partial-merge order and
correctness checking. We measured the centralized cost instead of hiding it.

**Why is the Phase 3 speedup measured against MPI-1, not sequential?**
The sequential binary streams with buffered I/O, while the MPI binary uses mmap
and a different start-up path. To isolate the parallel scaling, Phase 3 uses a
same-session MPI-1 baseline. The Phase 4 demo uses sequential because it asks
the user-facing question: what happens if I replace the sequential binary?

**Why is OpenMP-8 slower than OpenMP-4 in the demo?**
The host has four physical cores, so eight threads use SMT. In that session
there was also large host noise: the three OpenMP-8 runs were 14.098, 11.944 and
5.025 s. The median is honest but unstable. The five-run Phase 2 campaign at a
calmer time measured 3.38x at eight threads.

**Why did weak scaling get worse?**
Each rank still does the same 500,000-record work, but rank 0 also scans the
file, receives every remote state and merges it. As ranks grow, that serial tail
and shared memory bandwidth are a larger fraction. Efficiency fell from 1.000
to 0.284 at eight ranks.

**Why is hybrid 4x2 the best Phase 3 configuration?**
It balances two OpenMP threads per rank with four ranks, which gives eight
workers without too many MPI states. Hybrid 2x4 has only two ranks but four
threads each; the measured result was slower. The margin over MPI-8 was about
9%, so we do not claim hybrid always wins.

**What is the Karp-Flatt metric?**
A way to estimate the non-parallel fraction from measured speedup. We computed
it in the Phase 3 report; it increases with worker count, which matches the
serial planning and reduction tail. It is an interpretation tool, not a substitute
for the raw measurements.

**What are the main limitations?**
One WSL2 node, batch mode, simple threshold rules, schema-based CSV/syslog
parsing, per-IP timestamp vectors that grow with input, host-endian MPI state,
and performance that is specific to this laptop.

**What would you do next?**
Streaming ingestion, multi-node MPI with explicit data distribution, adaptive
or work-stealing chunk assignment, compressed input, more formats, and a fair
comparison with a production tool on the same data.

**Why didn't you compare speed with Splunk or ELK?**
They solve a larger problem: storage, indexing, search and dashboards. A fair
comparison would need a cluster, a schema and a query workload. We used them as
domain and feature references, not as performance baselines.

**What was the hardest bug?**
CSV chunk boundaries. A newline inside a quoted field is not a record boundary.
The first simple cut failed on the quoted fixture; we added a quote-state scan
and boundary fixtures that force cuts inside quoted fields.

**What did you learn?**
Correctness and speed are separate problems. Most of the work went into safe
partitioning, deterministic merging and field-by-field comparison. The second
lesson is that the machine matters: same-session baselines are essential on a
shared WSL2 host.

## 9. Claims to avoid

- "We got 8x speedup." The best measured value is about 3.7x, and the final
  demo best is 3.10x.
- "The speedup is linear." It is not; explain SMT, serial planning, reduction
  and memory bandwidth.
- "It is a SIEM product." It is a course-scale batch analyzer with five rules.
- "It scales across nodes." MPI was tested on one host only.
- "The parallel version is always faster." For small files, `mpirun` start-up
  can dominate; on 100K the internal MPI work was faster but end-to-end was not.
- "The report numbers are universal." They are from this WSL2 laptop; quote
  ratios from the same session.

## 10. Last-minute checklist

- [ ] `git status` is clean and `phase4-final` is checked out.
- [ ] `make -j4` succeeds.
- [ ] `results/phase4_demo.json`, `.md`, `.csv` and `_runs.csv` exist.
- [ ] `docs/final_report.pdf` opens and has eight numbered sections.
- [ ] `git tag -n1` shows all four tags.
- [ ] The demo commands are copied into a terminal scratch buffer.
- [ ] You can state the best measured speedup and its baseline without looking.
- [ ] You can explain one limitation and one alternative design.
- [ ] You have a fallback if MPI or the projector fails.
