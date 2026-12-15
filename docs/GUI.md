# Local dashboard

`make gui` builds the project if needed and opens a dependency-free browser
dashboard at <http://127.0.0.1:8765>. The dashboard is a presentation layer
added after the `phase4-final` tag. It calls the same binaries as the test
suite; it does not reimplement the detection rules and does not alter the
committed measurements.

## Views

| View | What it does |
|---|---|
| Analyze | Runs sequential, OpenMP, MPI or hybrid on a built-in sample or an uploaded `.csv`/`.log`/`.txt`, renders the returned JSON, and exports the report |
| Performance | Reads `results/phase4_demo.json` and charts the measured 5M-record medians; the best configuration is 3.10x on hybrid 2 ranks x 4 threads |
| Detection rules | Documents the five time-window rules, thresholds, default state and the parse-to-report pipeline |

The Analyze view also exposes every rule as a toggle, engine-specific worker
controls (threads and/or ranks), per-run wall and processing times, severity
mix, findings by rule, top source IPs, malformed samples, the exact command and
the analyzer configuration. All values are copied from the analyzer's JSON
report; the interface never invents a finding or edits a timing.

## Design

- Light warm-ivory theme, serif display type, deep-green ink and a single gold
  accent.
- No external fonts, icons, scripts or CDNs. Icons are an inline SVG sprite in
  `gui/index.html`; the favicon is `gui/favicon.svg`.
- Responsive from wide desktops down to narrow phone layouts.
- Respects `prefers-reduced-motion`.
- Local-only badge, no analytics and no network requests beyond the local
  server.

## Backend

`scripts/gui.py` is a Python standard-library `ThreadingHTTPServer`:

| Route | Purpose |
|---|---|
| `GET /` | dashboard |
| `GET /api/health` | release, host, engines, samples and limits |
| `GET /api/demo` | measured Phase 4 summary from `results/phase4_demo.json` |
| `POST /api/analyze` | run a sample or raw upload and return the analyzer report |
| `GET /docs/final_report.pdf` | final report |
| `GET /docs/RUNBOOK.md` | runbook |

Samples are selected with `?sample=sample.csv`; uploads send the raw file body
with `?name=file.csv`. Both accept `engine=sequential|openmp|mpi|hybrid`,
`threads=N`, `ranks=N` and `disabled=rule1,rule2`. The server:

- binds to `127.0.0.1` by default;
- runs only one analysis at a time (`RUN_LOCK`);
- enforces a 256 MB upload limit (`--max-upload-mb`);
- writes uploads to a fresh `tempfile.mkdtemp` directory and removes it in a
  `finally` block;
- kills the whole analyzer process group on the five-minute timeout;
- uses `mpirun -n R -bind-to none` for MPI and hybrid, with
  `OMP_NUM_THREADS` set for the hybrid build.

The same data flows through the command line and the dashboard, so a dashboard
result can be reproduced by copying the displayed command.

## Tests

```bash
make test-gui
```

`tests/test_gui.py` starts the server on an ephemeral loopback port and covers:

- health, static assets, the report PDF and the demo summary;
- sequential, OpenMP, MPI and hybrid sample runs (MPI/hybrid skip if the build
  or launcher is unavailable);
- rule disabling, syslog input and upload name sanitization;
- invalid engine, thread bounds, unknown rules, empty uploads, unsupported
  extensions and the upload limit.

The suite asserts the same hand-checked sample values used by the analyzer
tests: 29 records read, 26 valid, 3 malformed, 10 unique source IPs and 3
findings for `data/sample.csv`.

## Verification

Checked on 14-15 December 2026 under WSL2 (Python 3.13.18, MPICH 4.3.2,
AMD Ryzen 5 PRO 3500U, 8 logical CPUs):

- `make test-gui`: 16/16 HTTP integration tests passed, including sequential,
  OpenMP, MPI and hybrid runs against `data/sample.csv`.
- Headless Microsoft Edge 159.0.4402.55: 28/28 interaction checks passed with
  zero console errors. The checks selected OpenMP, loaded the sample, toggled
  a rule, ran the analysis, filtered findings, switched all three views,
  verified the measured 3.10x performance summary and reran the analysis.
- Layouts were inspected at 1440 px, 900 px and 500 px widths. Screenshots are
  generated locally for review and are not committed.
- Every engine returned the expected 3 findings and 26 valid records for
  `data/sample.csv`, matching `tests/test_gui.py` and the analyzer suite.
