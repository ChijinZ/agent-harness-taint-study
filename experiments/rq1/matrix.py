"""
Generate a full input-surface x semantic-sink matrix with representative paths or absence explanations.
"""

from __future__ import annotations

import json

from experiments.paths import OUTPUTS, PROCESSED
from experiments.rq1.results import load_results

TAINT_JSON = PROCESSED / "external_input_surfaces_taint.json"
REP_JSON = PROCESSED / "input_surface_sink_representative_paths.json"
OUT_MD = OUTPUTS / "input_surface_sink_matrix.md"
OUT_JSON = PROCESSED / "input_surface_sink_matrix.json"

INPUTS = [
    "user_interaction_inputs",
    "network_control_inputs",
    "external_content_inputs",
    "configuration_inputs",
    "extension_inputs",
    "persistent_state_inputs",
    "automated_trigger_inputs",
    "runtime_observation_inputs",
]

GROUPS = [
    ("initial_task_input_sinks", "Initial-task-input sinks"),
    ("reasoning_state_sinks", "Reasoning-state sinks"),
    ("execution_control_sinks", "Execution-control sinks"),
]


def main() -> None:
    OUTPUTS.mkdir(parents=True, exist_ok=True)
    taint = load_results(TAINT_JSON)
    reps = json.loads(REP_JSON.read_text(encoding="utf-8"))
    audit = taint["audit"]
    if reps.get("audit") != audit:
        raise ValueError("Regenerate representative paths after changing the inputs")
    rep_map = {(row["category"], row["sink_group"]): row for row in reps["pairs"]}
    observed = {
        (item["category"], group["id"])
        for item in taint["summary"]["category_to_semantic_sinks"]
        for group in item["semantic_sink_groups"]
    }

    rows = []
    for category in INPUTS:
        for gid, gname in GROUPS:
            key = (category, gid)
            row = {
                "input_surface": category,
                "sink_group": gid,
                "sink_group_display_name": gname,
                "observed": key in rep_map,
                "candidate": key in observed,
            }
            if key in rep_map:
                rep = rep_map[key]
                row["status"] = "observed"
                row["representative_sink"] = rep["representative_sink"]
                row["path_length"] = rep["path_length"]
                row["path"] = rep["path"]
                row["explanation"] = rep["explanation"]
            else:
                row["status"] = "not_observed"
                row["representative_sink"] = None
                row["path_length"] = 0
                row["path"] = []
                row["explanation"] = (
                    "No strong taint path was recovered for this pair in the current conservative configuration."
                )
            rows.append(row)

    OUT_JSON.write_text(json.dumps({"rows": rows, "audit": audit}, indent=2), encoding="utf-8")

    lines = [
        "# External Input Surface Taint Results",
        "",
        "This report summarizes the current conservative taint-analysis results for OpenClaw external input surfaces.",
        "",
        "Primary data sources:",
        "- [external_input_surfaces_taint.json](../data/processed/external_input_surfaces_taint.json)",
        "- [input_surface_sink_matrix.json](../data/processed/input_surface_sink_matrix.json)",
        "",
        "## Method Summary",
        "",
        "- The analyzer uses function-level AST analysis with `ts-morph` and interprocedural taint summaries.",
        "- `source` functions are identified from the 8-category external-input taxonomy.",
        "- `sink` functions are grouped into 3 semantic sink groups:",
        "  - `Initial-task-input sinks`: external data is incorporated into the model-visible input at the beginning of an agent task or turn",
        "  - `Reasoning-state sinks`: external data enters the agent's ongoing reasoning state during execution, e.g. as tool results, provider-returned signals, or observations",
        "  - `Execution-control sinks`: external data changes agent dispatch, routing, wake-up, or turn triggering",
        "",
        "## Global Summary",
        "",
        f"- Functions analyzed: `{taint['summary']['functions_analyzed']}`",
        f"- Raw findings: {audit['findings']}",
        f"- Distinct source functions: {audit['distinct_source_functions']}",
        f"- Functions with multiple candidate labels: {audit['functions_with_multiple_labels']}",
        f"- Candidate paths: {audit['candidate_paths']}",
        f"- Convergence: {audit['converged'] if audit['converged'] is not None else 'unrecorded'}",
    ]
    indirect = taint["summary"].get("indirect_call_summary")
    if indirect:
        lines.extend(
            [
                f"- Broad indirect-call findings: `{indirect['indirect_findings']}/{indirect['total_findings']}`",
                f"- Broad indirect-call candidate paths: `{indirect['indirect_candidate_paths']}/{indirect['total_candidate_paths']}`",
                "",
                "## Indirect-Call Reachability Summary",
                "",
                (
                    "We count a source finding as involving indirect calls when the source function is itself "
                    "a callback or registration body, or when such a mechanism appears within "
                    f"`{indirect['ancestor_depth_bound']}` caller levels above it."
                ),
                "",
                (
                    f"Under this boundary-aware criterion, `{indirect['indirect_findings']}/{indirect['total_findings']}` "
                    "source findings and "
                    f"`{indirect['indirect_candidate_paths']}/{indirect['total_candidate_paths']}` "
                    "bounded candidate taint paths involve indirect calls."
                ),
                "",
            ]
        )
    lines.extend(
        [
            "| Semantic sink group | Meaning | Concrete sink ids | Findings | Categories |",
            "|---|---|---|---:|---|",
        ]
    )
    for group in taint["summary"]["semantic_sink_groups"]:
        lines.append(
            f"| {group['display_name']} | {group['description']} | "
            f"{', '.join(f'`{sink}`' for sink in group['sink_ids'])} | "
            f"{group['findings_count']} | {', '.join(f'`{item}`' for item in group['categories'])} |"
        )
    lines.extend(
        [
            "",
            "## Category Summary",
            "",
            "| Category | Findings | Modules | Semantic sink groups |",
            "|---|---:|---|---|",
        ]
    )
    category_to_groups = {
        item["category"]: [group["display_name"] for group in item["semantic_sink_groups"]]
        for item in taint["summary"]["category_to_semantic_sinks"]
    }
    for category in taint["summary"]["categories"]:
        lines.append(
            f"| `{category['category']}` | {category['count']} | "
            f"{', '.join(f'`{item}`' for item in category['modules'])} | "
            f"{', '.join(f'`{item}`' for item in category_to_groups.get(category['category'], []))} |"
        )
    lines.extend(
        [
            "",
            "## Input Surface x Sink Matrix",
            "",
            "This matrix records whether each input-surface / semantic-sink pair is observed by the current conservative taint analysis, and gives either a representative path or an absence explanation.",
            "",
            "| Input Surface | Sink Group | Status | Representative Sink | Path Length |",
            "|---|---|---|---|---:|",
        ]
    )
    for row in rows:
        lines.append(
            f"| {row['input_surface']} | {row['sink_group_display_name']} | {row['status']} | "
            f"{('`' + row['representative_sink'] + '`') if row['representative_sink'] else ''} | {row['path_length']} |"
        )
    lines.append("")
    lines.append("## Pair Explanations")
    lines.append("")
    for category in INPUTS:
        lines.append(f"## {category}")
        lines.append("")
        for gid, gname in GROUPS:
            row = next(
                item for item in rows if item["input_surface"] == category and item["sink_group"] == gid
            )
            lines.append(f"### {gname}")
            lines.append("")
            lines.append(f"- Status: `{row['status']}`")
            if row["representative_sink"]:
                lines.append(f"- Representative sink: `{row['representative_sink']}`")
                lines.append(f"- Path length: `{row['path_length']}`")
                lines.append("- Path:")
                for idx, step in enumerate(row["path"], start=1):
                    lines.append(f"  {idx}. `{step['function']}` in `{step['file']}:{step['line']}`")
            lines.append("- Explanation:")
            lines.append(f"  {row['explanation']}")
            lines.append("")
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
