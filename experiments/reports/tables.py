"""Export study tables from analysis results and runtime traces."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from experiments.paths import OUTPUTS, PROCESSED

OUT_DIR = OUTPUTS / "tables"
INPUT_SURFACE_ORDER = [
    "user_interaction_inputs",
    "network_control_inputs",
    "external_content_inputs",
    "configuration_inputs",
    "extension_inputs",
    "persistent_state_inputs",
    "automated_trigger_inputs",
    "runtime_observation_inputs",
]

INPUT_SURFACE_DISPLAY = {
    "user_interaction_inputs": "User Interaction",
    "network_control_inputs": "Network Control",
    "external_content_inputs": "External Content",
    "configuration_inputs": "Configuration",
    "extension_inputs": "Extensions",
    "persistent_state_inputs": "Persistent State",
    "automated_trigger_inputs": "Automated Triggers",
    "runtime_observation_inputs": "Runtime Observations",
}


def write_csv(path: Path, header: list[str], rows: list[list[object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def write_md(path: Path, title: str, header: list[str], rows: list[list[object]]) -> None:
    lines = [f"# {title}", "", "|" + "|".join(header) + "|", "|" + "|".join(["---"] * len(header)) + "|"]
    for row in rows:
        lines.append("|" + "|".join(str(item) for item in row) + "|")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def export_table_2() -> None:
    matrix = json.loads((PROCESSED / "input_surface_sink_matrix.json").read_text(encoding="utf-8"))["rows"]
    observed = {(row["input_surface"], row["sink_group"]): row["status"] == "observed" for row in matrix}
    sinks = ["initial_task_input_sinks", "reasoning_state_sinks", "execution_control_sinks"]
    if (
        len(matrix) != len(observed)
        or observed.keys() != {(s, g) for s in INPUT_SURFACE_ORDER for g in sinks}
        or any(r["status"] not in {"observed", "not_observed"} for r in matrix)
    ):
        raise ValueError("Expected a complete surface-by-sink matrix")
    header = ["Input Surface", "Initial Task Input", "Reasoning State", "Execution Control"]
    rows = []
    for surface in INPUT_SURFACE_ORDER:
        row = [INPUT_SURFACE_DISPLAY[surface]]
        for sink_group in sinks:
            row.append("checkmark" if observed[surface, sink_group] else "--")
        rows.append(row)
    write_csv(OUT_DIR / "table_2_input_surface_sink_matrix.csv", header, rows)
    write_md(
        OUT_DIR / "table_2_input_surface_sink_matrix.md",
        "Table 2. Input-Surface to Semantic-Sink Matrix",
        header,
        rows,
    )


def main() -> None:
    from experiments.reports.repetitions import export_runtime, from_indexes

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        export_table_2()
    except FileNotFoundError as error:
        print(f"Skipping table 2. Missing {error.filename}")
    else:
        print(f"Wrote table 2 to {OUT_DIR}")
    try:
        export_runtime(OUT_DIR, *from_indexes())
    except FileNotFoundError as error:
        print(f"Skipping three-repetition tables. Missing {error.filename}")


if __name__ == "__main__":
    main()
