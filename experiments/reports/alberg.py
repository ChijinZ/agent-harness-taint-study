import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from experiments.paths import OUTPUTS, PROCESSED
from experiments.rq3.history import pareto_metrics, top_count

DEFAULT_INPUT = PROCESSED / "input_surface_path_updates.json"
DEFAULT_UPDATE_PDF = OUTPUTS / "figures" / "alberg_update.pdf"
DEFAULT_UPDATE_PNG = OUTPUTS / "figures" / "alberg_update.png"


def full_population(data):
    rows = data.get("functions")
    if not rows or len(rows) != data["summary"]["total_path_functions"]:
        raise ValueError("Full function records required. Rebuild with npm run rq3.")
    if len({row["function"] for row in rows}) != len(rows):
        raise ValueError("Duplicate function IDs")
    for row in rows:
        ids = row["commit_ids"]
        if type(row["updates"]) is not int or row["updates"] != len(ids) or len(set(ids)) != len(ids):
            raise ValueError("Inconsistent update count")
    metrics = pareto_metrics(rows)
    if metrics != data["summary"]["pareto_updates"]:
        raise ValueError("Inconsistent update statistics")
    if not metrics["total_value"]:
        raise ValueError("No updates to plot")
    return rows


def alberg_curve(values):
    sorted_values = np.sort(np.array(values, dtype=float))[::-1]
    total = sorted_values.sum()
    x = np.arange(1, len(sorted_values) + 1) / len(sorted_values)
    y = np.cumsum(sorted_values) / total if total > 0 else np.zeros_like(x)
    return x, y


def share_at(x, y, target):
    return y[top_count(len(x), round(target * 100)) - 1]


def style_axes(ax):
    ax.set_box_aspect(1)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ticks = np.arange(0.0, 1.01, 0.1)
    ax.set_xticks(ticks)
    ax.set_yticks(ticks)
    ax.grid(True, linestyle=(0, (1.5, 3)), linewidth=0.8, alpha=0.7)
    ax.tick_params(axis="both", labelsize=14)
    for spine in ax.spines.values():
        spine.set_linewidth(1.0)


def draw_panel(ax, x, y, y10, y20, ylabel, color):
    style_axes(ax)
    ax.plot(x, y, linewidth=2.4, marker="^", markersize=4.2, color=color)
    ax.axvline(top_count(len(x), 20) / len(x), linestyle="--", linewidth=1.0, color="#777777")
    ax.axhline(y20, linestyle="--", linewidth=1.0, color="#777777")
    ax.text(
        0.54,
        0.16,
        f"top 20% -> {y20 * 100:.2f}%\ntop 10% -> {y10 * 100:.2f}%",
        transform=ax.transAxes,
        fontsize=14,
        bbox={"facecolor": "white", "edgecolor": "#666666", "boxstyle": "round,pad=0.25"},
    )
    ax.set_xlabel("Share of Taint-Path Functions", fontweight="bold", fontsize=16)
    ax.set_ylabel(ylabel, fontweight="bold", fontsize=16)


def render_figure(x, y, y10, y20, ylabel, color, out_pdf, out_png):
    fig, ax = plt.subplots(1, 1, figsize=(5.2, 5.2), dpi=300)
    draw_panel(ax, x, y, y10, y20, ylabel, color)
    fig.tight_layout()
    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_pdf, bbox_inches="tight")
    fig.savefig(out_png, bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Generate an Alberg diagram for taint-path updates.")
    parser.add_argument("--input", default=str(DEFAULT_INPUT))
    parser.add_argument("--update-out-pdf", default=str(DEFAULT_UPDATE_PDF))
    parser.add_argument("--update-out-png", default=str(DEFAULT_UPDATE_PNG))
    args = parser.parse_args()

    input_path = Path(args.input)
    update_out_pdf = Path(args.update_out_pdf)
    update_out_png = Path(args.update_out_png)

    data = json.loads(input_path.read_text(encoding="utf-8"))
    records = full_population(data)
    updates = [row["updates"] for row in records]

    x_updates, y_updates = alberg_curve(updates)

    updates_10 = share_at(x_updates, y_updates, 0.1)
    updates_20 = share_at(x_updates, y_updates, 0.2)

    plt.rcParams.update(
        {
            "font.family": "serif",
            "axes.labelsize": 16,
            "xtick.labelsize": 14,
            "ytick.labelsize": 14,
        }
    )

    render_figure(
        x_updates,
        y_updates,
        updates_10,
        updates_20,
        "Cumulative Share of Code Updates",
        "#4C78A8",
        update_out_pdf,
        update_out_png,
    )
    print(f"Wrote {update_out_pdf}")
    print(f"Wrote {update_out_png}")


if __name__ == "__main__":
    main()
