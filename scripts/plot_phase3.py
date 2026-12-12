#!/usr/bin/env python3
"""Draw the Phase 3 result figures from results/phase3_mpi.json.

The benchmark stores all measured observations.  This script only plots the
aggregate medians; it does not alter or estimate any value.  Pillow is used
because matplotlib is not installed in the course environment.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT_REGULAR = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

BACKGROUND = (255, 255, 255)
AXIS = (45, 55, 65)
GRID = (225, 230, 235)
TEXT = (30, 35, 40)
COLORS = [(31, 119, 180), (214, 39, 40), (44, 160, 44),
          (148, 103, 189), (255, 127, 14)]


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    path = FONT_BOLD if bold else FONT_REGULAR
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def line_chart(path: Path,
               title: str,
               subtitle: str,
               x_values: list[int],
               x_label: str,
               y_label: str,
               series: list[tuple[str, list[tuple[int, float]]]],
               y_max: float) -> None:
    width, height = 1400, 840
    image = Image.new("RGB", (width, height), BACKGROUND)
    draw = ImageDraw.Draw(image)
    left, right, top, bottom = 120, 50, 135, 120
    plot_left, plot_right = left, width - right
    plot_top, plot_bottom = top, height - bottom

    draw.text((left, 26), title, fill=TEXT, font=font(30, True))
    draw.text((left, 66), subtitle, fill=(90, 98, 105), font=font(17))
    draw.text((left, 98), f"Y axis: {y_label}", fill=(90, 98, 105),
              font=font(17))

    # Horizontal grid and y-axis labels.
    for step in range(0, 6):
        value = y_max * step / 5
        y = plot_bottom - (plot_bottom - plot_top) * step / 5
        draw.line((plot_left, y, plot_right, y), fill=GRID, width=2)
        label = f"{value:.1f}"
        text_font = font(18)
        text_width = draw.textlength(label, font=text_font)
        draw.text((plot_left - 14 - text_width, y - 11), label,
                  fill=TEXT, font=text_font)

    draw.line((plot_left, plot_top, plot_left, plot_bottom), fill=AXIS, width=2)
    draw.line((plot_left, plot_bottom, plot_right, plot_bottom), fill=AXIS,
              width=2)

    def x_position(value: int) -> float:
        if len(x_values) == 1:
            return (plot_left + plot_right) / 2
        index = x_values.index(value)
        return plot_left + (plot_right - plot_left) * index / (len(x_values) - 1)

    for value in x_values:
        x = x_position(value)
        draw.line((x, plot_bottom, x, plot_bottom + 8), fill=AXIS, width=2)
        label = str(value)
        text_font = font(18)
        text_width = draw.textlength(label, font=text_font)
        draw.text((x - text_width / 2, plot_bottom + 16), label,
                  fill=TEXT, font=text_font)

    label_width = draw.textlength(x_label, font=font(20))
    draw.text(((plot_left + plot_right - label_width) / 2, height - 55),
              x_label, fill=TEXT, font=font(20))

    # Data first, then an opaque legend panel, so lines never cross labels.
    for index, (_, points) in enumerate(series):
        color = COLORS[index % len(COLORS)]
        ordered = sorted(points)
        if len(ordered) > 1:
            draw.line([(x_position(x), plot_bottom -
                        (plot_bottom - plot_top) * (y / y_max))
                       for x, y in ordered], fill=color, width=4)
        for x, y in ordered:
            px = x_position(x)
            py = plot_bottom - (plot_bottom - plot_top) * (y / y_max)
            draw.ellipse((px - 7, py - 7, px + 7, py + 7), fill=color,
                         outline=BACKGROUND, width=2)

    legend_box = (plot_right - 310, plot_top + 4,
                  width - 10, plot_top + len(series) * 28 + 12)
    draw.rectangle(legend_box, fill=BACKGROUND, outline=(205, 210, 215),
                   width=2)

    legend_y = plot_top + 8
    for index, (label, _) in enumerate(series):
        color = COLORS[index % len(COLORS)]
        draw.rectangle((plot_right - 300, legend_y, plot_right - 270,
                        legend_y + 16), fill=color)
        draw.text((plot_right - 258, legend_y - 3), label, fill=TEXT,
                  font=font(17))
        legend_y += 28

    image.save(path)


def bar_chart(path: Path,
              title: str,
              subtitle: str,
              groups: list[str],
              labels: list[str],
              values: dict[str, list[float | None]],
              y_label: str) -> None:
    width, height = 1400, 840
    image = Image.new("RGB", (width, height), BACKGROUND)
    draw = ImageDraw.Draw(image)
    left, right, top, bottom = 120, 50, 135, 140
    plot_left, plot_right = left, width - right
    plot_top, plot_bottom = top, height - bottom

    draw.text((left, 26), title, fill=TEXT, font=font(30, True))
    draw.text((left, 66), subtitle, fill=(90, 98, 105), font=font(17))
    draw.text((left, 98), f"Y axis: {y_label}", fill=(90, 98, 105),
              font=font(17))

    maximum = max(
        value for series in values.values() for value in series
        if value is not None
    ) * 1.15
    for step in range(0, 6):
        value = maximum * step / 5
        y = plot_bottom - (plot_bottom - plot_top) * step / 5
        draw.line((plot_left, y, plot_right, y), fill=GRID, width=2)
        label = f"{value:.1f}"
        text_font = font(18)
        text_width = draw.textlength(label, font=text_font)
        draw.text((plot_left - 14 - text_width, y - 11), label,
                  fill=TEXT, font=text_font)

    draw.line((plot_left, plot_top, plot_left, plot_bottom), fill=AXIS, width=2)
    draw.line((plot_left, plot_bottom, plot_right, plot_bottom), fill=AXIS,
              width=2)

    group_width = (plot_right - plot_left) / len(groups)
    bar_width = group_width * 0.72 / len(labels)
    for group_index, group in enumerate(groups):
        center = plot_left + group_width * (group_index + 0.5)
        start = center - group_width * 0.36
        for label_index, label in enumerate(labels):
            value = values[label][group_index]
            if value is None:
                continue
            x0 = start + bar_width * label_index
            x1 = x0 + bar_width * 0.86
            y = plot_bottom - (plot_bottom - plot_top) * value / maximum
            color = COLORS[label_index % len(COLORS)]
            draw.rectangle((x0, y, x1, plot_bottom), fill=color)
            draw.text(((x0 + x1) / 2, y - 8), f"{value:.2f}", fill=TEXT,
                      font=font(15), anchor="ms")
        text_font = font(20, True)
        text_width = draw.textlength(group, font=text_font)
        draw.text((center - text_width / 2, plot_bottom + 18), group,
                  fill=TEXT, font=text_font)

    legend_x = plot_left
    for index, label in enumerate(labels):
        color = COLORS[index % len(COLORS)]
        draw.rectangle((legend_x, height - 62, legend_x + 18,
                        height - 44), fill=color)
        draw.text((legend_x + 26, height - 65), label, fill=TEXT,
                  font=font(17))
        legend_x += 22 + draw.textlength(label, font=font(17)) + 24

    image.save(path)


def row_for(rows: list[dict], configuration: str) -> dict | None:
    return next((row for row in rows if row["configuration"] == configuration), None)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path,
                        default=Path(__file__).resolve().parent.parent /
                        "results" / "phase3_mpi.json")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    payload = json.loads(args.json.read_text())
    out_dir = args.out_dir or args.json.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    strong_rows = payload["strong_scaling"]
    if not strong_rows:
        print("error: no strong-scaling rows in the result file", flush=True)
        return 2
    largest = max(strong_rows, key=lambda row: int(row["records"]))
    largest_name = str(largest["dataset"])
    largest_records = int(largest["records"])
    strong_5m = [row for row in strong_rows
                 if row["dataset"] == largest_name]

    mpi_5m = [row_for(strong_5m, f"mpi-{ranks}") for ranks in (1, 2, 4, 8)]
    mpi_5m = [row for row in mpi_5m if row is not None]
    hybrid_5m = [row for row in (row_for(strong_5m, "hybrid-2x2"),
                                 row_for(strong_5m, "hybrid-2x4"))
                 if row is not None]
    openmp_5m = [row_for(strong_5m, f"openmp-{threads}")
                 for threads in (1, 4, 8)]
    openmp_5m = [row for row in openmp_5m if row is not None]

    series = [
        ("Pure MPI (ranks x 1)",
         [(int(row["total_workers"]), float(row["speedup_vs_baseline"]))
          for row in mpi_5m]),
        ("Hybrid (best rank x thread)",
         [(int(row["total_workers"]), float(row["speedup_vs_baseline"]))
          for row in hybrid_5m]),
        ("Pure OpenMP (1 x threads)",
         [(int(row["total_workers"]), float(row["speedup_vs_baseline"]))
          for row in openmp_5m]),
    ]
    maximum = max(value for _, points in series for _, value in points)
    line_chart(
        out_dir / "phase3_strong_speedup.png",
        f"Strong scaling on {largest_records:,} records",
        "Median internal time; baseline is same-session MPI 1 rank",
        [1, 2, 4, 8],
        "Total workers (MPI ranks x OpenMP threads)",
        "Speedup vs 1 MPI worker",
        series,
        max(1.0, maximum) * 1.08,
    )

    weak_records = int(payload["weak_records_per_rank"])
    weak = [
        row for row in payload["weak_scaling"]
        if int(row["records"]) == int(row["ranks"]) * weak_records
    ]
    weak_series = [
        ("Pure MPI", [(int(row["ranks"]), float(row["weak_efficiency"]))
                      for row in sorted(weak, key=lambda item: int(item["ranks"]))]),
    ]
    weak_hybrid_rows = [
        row for row in payload.get("weak_scaling_hybrid", [])
        if int(row["records"]) == int(row["ranks"]) * weak_records
    ]
    if weak_hybrid_rows:
        weak_series.append(
            ("Hybrid (2 threads/rank)",
             [(int(row["ranks"]), float(row["weak_efficiency"]))
              for row in sorted(weak_hybrid_rows,
                                key=lambda item: int(item["ranks"]))])
        )
    line_chart(
        out_dir / "phase3_weak_efficiency.png",
        "Weak scaling at 500,000 records per rank",
        "Paired 1-rank reference; ideal is 1.000",
        sorted({int(row["ranks"]) for row in weak}),
        "MPI ranks",
        "Weak efficiency",
        weak_series,
        1.15,
    )

    tradeoff = [row for row in strong_5m
                if int(row["total_workers"]) in (4, 8)]
    group_labels = ["4 workers", "8 workers"]
    configurations = [
        ("MPI Rx1", "mpi-4", "mpi-8"),
        ("Hybrid 2x2 / 4x2", "hybrid-2x2", "hybrid-4x2"),
        ("Hybrid 2x4", None, "hybrid-2x4"),
        ("OpenMP 1xT", "openmp-4", "openmp-8"),
    ]
    values: dict[str, list[float | None]] = {}
    labels: list[str] = []
    for label, four_name, eight_name in configurations:
        four = row_for(tradeoff, four_name) if four_name else None
        eight = row_for(tradeoff, eight_name) if eight_name else None
        if four is None and eight is None:
            continue
        values[label] = [
            float(four["median_internal_seconds"]) if four else None,
            float(eight["median_internal_seconds"]) if eight else None,
        ]
        labels.append(label)
    bar_chart(
        out_dir / "phase3_hybrid_tradeoff.png",
        f"Hybrid trade-off at fixed worker counts ({largest_records:,} records)",
        "Lower is better; median internal time in seconds",
        group_labels,
        labels,
        values,
        "Median internal time (s)",
    )

    print(f"wrote {out_dir / 'phase3_strong_speedup.png'}")
    print(f"wrote {out_dir / 'phase3_weak_efficiency.png'}")
    print(f"wrote {out_dir / 'phase3_hybrid_tradeoff.png'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(__import__("sys").argv[1:]))
