# Runbook

This runbook explains how to build, test, demonstrate and package each phase of
the project. Every phase is a tagged release with exactly four commits, so the
commands below can be run from a clean clone without depending on a later
phase.

## 1. Prerequisites

Linux or WSL2 with:

- `g++` with C++17 and OpenMP support
- `make`
- Python 3.9 or newer (standard library only)
- an MPI implementation: `mpicxx`, `mpirun` (tested with MPICH 4.3.2)
- TeX Live with `pdflatex`, TikZ and pgfplots, only for rebuilding the report

On Ubuntu:

```bash
sudo apt update
sudo apt install build-essential mpich python3 \
    texlive-latex-base texlive-latex-recommended texlive-latex-extra \
    texlive-fonts-recommended poppler-utils
```

The analyzer itself does not need TeX Live, a database or any Python package
outside the standard library.

Check the toolchain:

```bash
g++ --version
mpicxx --version
mpirun --version
python3 --version
pdflatex --version
```

If `mpicxx` is missing, the Makefile still builds the sequential and OpenMP
binaries, but `make verify` silently skips the MPI targets. Install MPI before
the Phase 3 or Phase 4 demonstration.

## 2. Get the repository

```bash
git clone <repository-url> Parallel-Log-SIEM-Analytics
cd Parallel-Log-SIEM-Analytics
git tag -n1
```

The expected tags are `phase1`, `phase2`, `phase3` and `phase4-final`. The
working tree should be clean before each phase check.

## 3. Phase 1 - sequential baseline

```bash
git checkout phase1
make clean
make -j4
make test
```

Expected result:

```text
25 passed, 0 failed
```

Quick manual checks:

```bash
./build/log_analyzer data/sample.csv
./build/log_analyzer data/sample_syslog.log --reference-year 2026
./build/log_analyzer data/sample.csv --quiet
./build/log_analyzer data/sample.csv --format json --output /tmp/report.json
```

The sample CSV reports 29 records read, 26 valid, 3 malformed and 3 findings.
The `--quiet` line ends with `processing_seconds=...`.

Optional baseline benchmark (generates datasets under `data/generated/`):

```bash
make benchmark-quick
```

The full Phase 1 benchmark is `make benchmark` (100K, 1M, 5M, 10M; five runs,
one warm-up). It takes much longer and is not needed for the viva.

## 4. Phase 2 - OpenMP

```bash
git checkout phase2
make clean
make -j4
make verify
```

Expected output includes:

```text
25 passed, 0 failed
25 passed, 0 failed
284 parallel comparisons passed, 0 failed
```

`make verify` runs the sequential tests, the OpenMP tests and the field-by-field
comparison harness. Manual check:

```bash
./build/log_analyzer_omp data/sample.csv --threads 4
./build/log_analyzer_omp data/sample.csv --threads 8 --quiet
```

Optional cross-phase baseline recheck:

```bash
make phase1-worktree   # builds the phase1 tag in /tmp/phase1-worktree
make recheck-baseline  # measures Phase 1 and current sequential in one session
```

This is optional because it needs the `phase1` tag and a second build tree.

## 5. Phase 3 - MPI and hybrid

```bash
git checkout phase3
make clean
make -j4
make verify
```

Expected output includes:

```text
25 passed, 0 failed
25 passed, 0 failed
284 parallel comparisons passed, 0 failed
25 passed, 0 failed
592 MPI/hybrid comparisons passed, 0 failed
25 passed, 0 failed
```

Manual checks:

```bash
mpirun -n 4 -bind-to none ./build/log_analyzer_mpi data/sample.csv
OMP_NUM_THREADS=2 mpirun -n 4 -bind-to none \
    ./build/log_analyzer_hybrid data/sample.csv --threads 2
```

Always use `-bind-to none` for the hybrid build. Binding a rank to one core
would also pin its OpenMP threads and make the hybrid comparison meaningless.

Optional Phase 3 benchmark and plots:

```bash
make benchmark-mpi   # strong, weak and hybrid campaigns; long-running
make plot-mpi        # regenerate results/phase3_*.png from the stored JSON
```

Do not compare Phase 3 absolute times with the Phase 2 table. They were
measured in different host sessions. Use the same-session baseline inside each
result file.

## 6. Phase 4 - final release

```bash
git checkout phase4-final
make clean
make -j4
make verify
```

Expected output is the same full suite as Phase 3. The captured output of the
final clean-checkout run is committed in `results/phase4_verification.txt`.

### 6.1 Same-session demonstration

```bash
make demo
```

Defaults: 5,000,000 records, three measured runs, one warm-up, configurations
`sequential,openmp-2,openmp-4,openmp-8,mpi-2,mpi-4,mpi-8,hybrid-2x4`.
It writes:

- `results/phase4_demo.json` - summary, environment, dataset checksum and runs
- `results/phase4_demo.csv` - one row per configuration
- `results/phase4_demo.md` - human-readable report
- `results/phase4_demo_runs.csv` - every measured run

The demo checks that all configurations report the same valid, malformed and
finding counts as the sequential run. It fails rather than writing a mismatched
table.

Short rehearsal (generates a 1M dataset and takes far less time):

```bash
make demo-quick
```

`demo-quick` writes to `results/tmp/` so it does not overwrite the committed 5M
evidence.

### 6.2 Final report PDF

```bash
make report
```

This first regenerates `docs/phase4_demo_table.tex` and
`docs/phase4_demo_chart.tex` from `results/phase4_demo.json`, then runs
`pdflatex` twice. The result is `docs/final_report.pdf`.

If TeX reports a missing package, install `texlive-latex-extra` and
`texlive-fonts-recommended`. The report uses the standard Computer Modern
fonts, so `lmodern.sty` is not required. Remove intermediate files with:

```bash
make report-clean
```

### 6.3 Submission archive

```bash
make package
```

The archive is written outside the repository as
`../Parallel-Log-SIEM-Analytics-submission.zip`. It includes the report PDF,
the tagged history, the dashboard and the evidence, and excludes `build/`,
generated datasets, Python caches, object files and LaTeX intermediate files.

### 6.4 Local dashboard (post-tag presentation layer)

The dashboard is an optional browser front end added after the
`phase4-final` tag. It does not modify the analyzers, the four-commit phase
history or the committed measurements.

```bash
make gui      # builds if needed, then opens http://127.0.0.1:8765
make test-gui # 16 HTTP API tests that execute the real binaries
```

The server uses only the Python standard library, binds to `127.0.0.1`, and
deletes uploaded files when the run ends. The Analyze view runs the selected
binary on a built-in sample or a `.csv`/`.log`/`.txt` upload; the Performance
view reads `results/phase4_demo.json`; the Detection rules view documents the
five time windows. If port 8765 is busy, the server automatically tries the
next port and prints the URL.

## 7. Sanitizer checks (optional)

Each command builds a sanitizer binary and runs the full 25-test suite:

```bash
make sanitize-test          # sequential: ASan + UBSan
make sanitize-test-omp      # OpenMP: ASan + UBSan
make sanitize-test-mpi      # MPI: ASan + UBSan
make sanitize-test-hybrid   # hybrid: ASan + UBSan
make tsan-test              # OpenMP: ThreadSanitizer
```

Expected result for each: `25 passed, 0 failed`. Sanitizer runs are slower than
the normal tests. At the Phase 3/4 tags all five commands passed.

## 8. Release checks

Verify that each phase contains exactly four commits:

```bash
git rev-list --count phase1              # 4
git rev-list --count phase1..phase2      # 4
git rev-list --count phase2..phase3      # 4
git rev-list --count phase3..phase4-final # 4
```

Verify that the tags point at the expected commits:

```bash
git show --no-patch --oneline phase1
git show --no-patch --oneline phase2
git show --no-patch --oneline phase3
git show --no-patch --oneline phase4-final
```

The dashboard is a post-tag presentation layer, so `main` is one commit past
`phase4-final`. That extra commit contains only `gui/`, `scripts/gui.py`,
`tests/test_gui.py`, `docs/GUI.md` and documentation/Makefile updates. It does
not change the analyzer or any measured result. Confirm the four phase counts
above are still 4/4/4/4 and that the tag still points at `04f4521`.

Check that the working tree is clean before packaging:

```bash
git status --short
```

## 9. Troubleshooting

**`mpicxx: command not found`.** Install MPICH or Open MPI, then rebuild. The
Makefile detects the compiler with `command -v`; without it, MPI targets and
tests are skipped.

**`tests/mpi_wrapper.sh: Permission denied`.** Some ZIP tools lose the Unix
executable bit. Fix it with:

```bash
chmod +x tests/mpi_wrapper.sh
```

**`mpirun` cannot launch the hybrid binary or threads are pinned.** Add
`-bind-to none`. Do not mix host binding with an OpenMP hybrid run.

**The report does not compile.** Use `pdflatex` from TeX Live, not a minimal
LaTeX install. The required packages are TikZ, pgfplots, booktabs, tabularx,
enumitem, float, caption, listings, fancyhdr and hyperref. Run `make report`
twice; the second pass resolves references.

**The demo numbers differ from the committed table.** That is expected on the
shared WSL2 host. Absolute times move between sessions. Quote the speedup from
the same session, and keep the min-max range. Do not replace the committed
evidence with a hand-picked faster run.

**The 5M dataset is missing.** It is generated automatically by `make demo`.
The file is about 369 MiB and lives in `data/generated/`, which is ignored by
Git.

**The dashboard says an engine is unavailable.** Run `make -j4` in the project
root, then reload the page. MPI and hybrid also need `mpirun` on `PATH`; the
dashboard checks both the binary and the launcher.

**The dashboard port is busy.** It tries the next free port and prints the URL.
Pass `--port 0` to let the operating system choose one, or `--verbose` to log
requests. Under WSL, if no browser opens, open the printed loopback URL from
Windows.

**An upload is rejected.** Only `.csv`, `.log` and `.txt` files are accepted,
empty files are rejected, and the default limit is 256 MB. Change it with
`python3 scripts/gui.py --max-upload-mb N`. Uploads are temporary and removed
after each run.

## 10. Cleanup

Remove optional worktrees after the baseline recheck:

```bash
git worktree remove /tmp/phase1-worktree --force
rm -rf /tmp/phase1-worktree
```

Remove build products and generated data:

```bash
make clean
rm -rf data/generated results/tmp
```
