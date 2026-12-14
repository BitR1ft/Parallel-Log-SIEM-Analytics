#!/usr/bin/env python3
"""Generate the LaTeX table and chart used by the final report.

The source of truth is results/phase4_demo.json, which is written by
scripts/demo_phase4.py.  Running this script after a new demo keeps the report
tables and figures in sync with the measured data; no number is copied by hand.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "phase4_demo.json"
TABLE = ROOT / "docs" / "phase4_demo_table.tex"
CHART = ROOT / "docs" / "phase4_demo_chart.tex"


def load_summary(path: Path) -> tuple[dict[str, object], list[dict[str, object]]]:
    if not path.exists():
        raise SystemExit(f"missing {path}; run 'make demo' first")
    payload = json.loads(path.read_text())
    summary = payload.get("summary")
    if not isinstance(summary, list) or not summary:
        raise SystemExit(f"{path}: missing non-empty summary list")
    if summary[0].get("configuration") != "sequential":
        raise SystemExit(f"{path}: first row must be the sequential baseline")
    for row in summary:
        for field in ("median_internal_seconds", "min_internal_seconds",
                      "max_internal_seconds", "median_wall_seconds",
                      "median_records_per_second", "speedup_vs_sequential",
                      "efficiency_vs_sequential"):
            if field not in row:
                raise SystemExit(f"{path}: row is missing {field}")
    return payload, summary


def write_table(payload: dict[str, object], summary: list[dict[str, object]]) -> None:
    dataset = payload["dataset"]
    method = payload.get("method", {})
    runs = int(method.get("runs", 3))
    warmups = int(method.get("warmups", 1))
    runs_text = {1: "One", 2: "Two", 3: "Three", 4: "Four",
                 5: "Five", 6: "Six"}.get(runs, str(runs))
    if warmups == 0:
        warmup_text = "no warm-up"
    elif warmups == 1:
        warmup_text = "one warm-up"
    else:
        warmup_text = f"{warmups} warm-ups"
    rows = []
    for row in summary:
        rows.append(
            f"{row['configuration']} & {row['total_workers']} & "
            f"{float(row['median_internal_seconds']):.3f} & "
            f"{float(row['min_internal_seconds']):.3f}--"
            f"{float(row['max_internal_seconds']):.3f} & "
            f"{float(row['median_wall_seconds']):.3f} & "
            f"{float(row['median_records_per_second']):,.0f} & "
            f"{float(row['speedup_vs_sequential']):.3f} & "
            f"{float(row['efficiency_vs_sequential']):.3f} \\\\"
        )

    table = (
        "\\begin{table}[H]\n"
        "\\centering\n"
        "\\small\n"
        "\\caption{Phase 4 same-session demo on "
        f"{int(dataset['records']):,} records "
        f"({float(dataset['input_mib']):.1f} MiB). {runs_text}\n"
        f"measured runs after {warmup_text}; internal time is the analyzer's\n"
        "\\code{processing\\_seconds}. Speedup uses the sequential median from this same\n"
        "session.}\n"
        "\\label{tab:demo}\n"
        "\\resizebox{\\textwidth}{!}{%\n"
        "\\begin{tabular}{@{}l r r r r r r r@{}}\n"
        "\\toprule\n"
        "\\textbf{Configuration} & \\textbf{Workers} & \\textbf{Median (s)} &\n"
        "\\textbf{Min--max (s)} & \\textbf{Wall (s)} & \\textbf{Records/s} &\n"
        "\\textbf{Speedup} & \\textbf{Efficiency} \\\\\n"
        "\\midrule\n"
        + "\n".join(rows)
        + "\n\\bottomrule\n"
        "\\end{tabular}%\n"
        "}\n"
        "\\end{table}\n"
    )
    TABLE.write_text(table)


def write_chart(summary: list[dict[str, object]]) -> None:
    coordinates = " ".join(
        f"({index},{float(row['speedup_vs_sequential']):.3f})"
        for index, row in enumerate(summary, 1)
    )
    labels = ",".join(str(row["configuration"]) for row in summary)
    ticks = ",".join(str(index) for index in range(1, len(summary) + 1))

    chart = (
        "\\begin{figure}[H]\n"
        "\\centering\n"
        "\\begin{tikzpicture}\n"
        "\\begin{axis}[\n"
        "  ybar,\n"
        "  width=0.95\\textwidth,\n"
        "  height=6.4cm,\n"
        "  ymin=0,\n"
        "  ymax=3.8,\n"
        "  ylabel={Speedup vs sequential},\n"
        f"  xtick={{{ticks}}},\n"
        f"  xticklabels={{{labels}}},\n"
        "  xticklabel style={rotate=30, anchor=east, font=\\small},\n"
        "  ylabel style={font=\\small},\n"
        "  tick label style={font=\\small},\n"
        "  bar width=12pt,\n"
        "  nodes near coords,\n"
        "  nodes near coords style={font=\\scriptsize},\n"
        "  enlarge x limits=0.08,\n"
        "  grid=major,\n"
        "  grid style={draw=black!12},\n"
        "]\n"
        f"\\addplot[fill=blue!45, draw=blue!60!black] coordinates {{{coordinates}}};\n"
        f"\\draw[dashed, red!60!black] (axis cs:1,1) -- (axis cs:{len(summary)},1);\n"
        "\\end{axis}\n"
        "\\end{tikzpicture}\n"
        "\\caption{Speedup measured in the Phase 4 same-session demo. The dashed line is\n"
        "1.0x (the sequential baseline). The eight-worker rows are limited by the four\n"
        "physical cores and by host noise; the table reports the min--max range.}\n"
        "\\label{fig:demo}\n"
        "\\end{figure}\n"
    )
    CHART.write_text(chart)


def main() -> int:
    payload, summary = load_summary(RESULTS)
    write_table(payload, summary)
    write_chart(summary)
    print(f"wrote {TABLE.relative_to(ROOT)}")
    print(f"wrote {CHART.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
