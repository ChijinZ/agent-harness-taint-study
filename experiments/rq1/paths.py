"""
Generate representative source-to-sink paths for each input-surface / semantic-sink pair.
"""

from __future__ import annotations

import json

from experiments.paths import OUTPUTS, PROCESSED
from experiments.rq1.results import load_results

INPUT_JSON = PROCESSED / "external_input_surfaces_taint.json"
OUTPUT_JSON = PROCESSED / "input_surface_sink_representative_paths.json"
OUTPUT_MD = OUTPUTS / "external_input_surface_representative_paths.md"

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

SINK_GROUP_ORDER = [
    "initial_task_input_sinks",
    "reasoning_state_sinks",
    "execution_control_sinks",
]

SINK_GROUP_DISPLAY = {
    "initial_task_input_sinks": "Initial-task-input sinks",
    "reasoning_state_sinks": "Reasoning-state sinks",
    "execution_control_sinks": "Execution-control sinks",
}

BASIS_RANK = {
    "source_expr_or_file_input": 3,
    "entry_parameters": 2,
    "returned_source_used_by_sink": 1,
    "semantic_pipeline_inference": 0,
}

SINK_PREFERENCE = {
    "initial_task_input_sinks": {
        "system_prompt_assembly": 3,
        "reply_generation": 2,
        "agent_context_assembly": 1,
    },
    "reasoning_state_sinks": {
        "provider_response_handling": 2,
        "tool_observation_bridge": 1,
    },
    "execution_control_sinks": {
        "channel_reply_dispatch": 4,
        "hook_dispatch_bridge": 3,
        "cron_isolated_agent_turn": 2,
        "acp_gateway_agent": 1,
    },
}


def readability_penalty(function_id: str) -> int:
    score = 0
    if "\n" in function_id:
        score += 2
    if '.command("' in function_id or ".action" in function_id:
        score += 2
    if "callback@" in function_id:
        score += 1
    return score


def choose_representative(
    findings: list[dict], category: str, sink_group: str
) -> tuple[dict, dict, list[dict]] | None:
    best = None
    best_score = None
    for finding in findings:
        if finding["source_category"] != category:
            continue
        for sink in finding.get("sinks", []):
            if sink["semantic_sink_group"] != sink_group:
                continue
            paths = sink.get("paths") or ([] if not sink.get("path") else [sink["path"]])
            if not paths:
                continue
            for path in paths:
                score = (
                    SINK_PREFERENCE.get(sink_group, {}).get(sink["sink"], 0),
                    len(path),
                    BASIS_RANK.get(sink.get("taint_basis", ""), -1),
                    1 if finding["module"] != "other" else 0,
                    -sum(readability_penalty(step["function"]) for step in path),
                )
                if best is None or score > best_score:
                    best = (finding, sink, path)
                    best_score = score
    return best


def is_strong_evidence(sink: dict, path: list[dict]) -> bool:
    return not (len(path) == 1 and sink.get("taint_basis") == "returned_source_used_by_sink")


def short_function_id(fn_id: str) -> str:
    return fn_id.split("::", 1)[1] if "::" in fn_id else fn_id


def explain_basis(basis: str) -> str:
    if basis == "source_expr_or_file_input":
        return "The taint originates from a source-like expression or file/input read inside the source function itself."
    if basis == "entry_parameters":
        return "The taint is carried into the path through function parameters that are later consumed by the sink."
    if basis == "returned_source_used_by_sink":
        return (
            "The source function returns data that is later consumed by a sink-relevant function downstream."
        )
    if basis == "semantic_pipeline_inference":
        return "The input record marks this message-to-prompt connection as an inference from the processing pipeline."
    return "The taint basis is inferred from the analyzer summaries."


def explain_path(category: str, sink_group: str, finding: dict, sink: dict, path: list[dict]) -> str:
    start = path[0]
    end = path[-1]
    mid = path[1:-1]
    bits = []
    bits.append(
        f"This path starts in `{start['file']}` at `{short_function_id(start['function'])}`, "
        f"which the analyzer classifies as `{category}`."
    )
    if mid:
        mid_names = ", ".join(f"`{short_function_id(step['function'])}`" for step in mid[:3])
        bits.append(f"It then flows through intermediate handler/context functions such as {mid_names}.")
    bits.append(
        f"It reaches `{sink['sink']}` in `{end['file']}` at `{short_function_id(end['function'])}`, "
        f"which belongs to `{SINK_GROUP_DISPLAY[sink_group]}`."
    )
    bits.append(explain_basis(sink.get("taint_basis", "")))
    if len(path) == 1 and sink.get("taint_basis") == "returned_source_used_by_sink":
        bits.append(
            "The recovered path is a single-node summary-attribution path: the analyzer has evidence that the value produced here is consumed by downstream sink-relevant logic, even though the full call chain is not expanded in the current static graph."
        )

    if sink_group == "initial_task_input_sinks":
        bits.append(
            "This path can carry input into the first model call of a task or turn."
        )
    elif sink_group == "reasoning_state_sinks":
        bits.append(
            "This path can carry input into later model calls through tool results, observations or other intermediate state."
        )
    else:
        bits.append(
            "This path can affect how the agent dispatches, routes or starts a task."
        )
    return " ".join(bits)


def main() -> None:
    OUTPUTS.mkdir(parents=True, exist_ok=True)
    data = load_results(INPUT_JSON, write_audit=True)
    findings = data["findings"]
    summary_pairs = {
        (item["category"], group["id"])
        for item in data["summary"]["category_to_semantic_sinks"]
        for group in item["semantic_sink_groups"]
    }

    rows = []
    weak_rows = []
    for category in INPUT_SURFACE_ORDER:
        for sink_group in SINK_GROUP_ORDER:
            if (category, sink_group) not in summary_pairs:
                continue
            reps = []
            for finding in findings:
                if finding["source_category"] != category:
                    continue
                for sink in finding.get("sinks", []):
                    if sink["semantic_sink_group"] != sink_group:
                        continue
                    for path in sink.get("paths") or ([] if not sink.get("path") else [sink["path"]]):
                        reps.append((finding, sink, path))
            strong_candidates = [item for item in reps if is_strong_evidence(item[1], item[2])]
            rep = (
                choose_representative(
                    [
                        {
                            **finding,
                            "sinks": [dict(sink, paths=[candidate])],
                        }
                        for finding, sink, candidate in strong_candidates
                    ],
                    category,
                    sink_group,
                )
                if strong_candidates
                else None
            )
            if rep is None and reps:
                rep = choose_representative(
                    [
                        {
                            **finding,
                            "sinks": [dict(sink, paths=[candidate])],
                        }
                        for finding, sink, candidate in reps
                    ],
                    category,
                    sink_group,
                )
            if not rep:
                continue
            finding, sink, path = rep
            target = rows if is_strong_evidence(sink, path) else weak_rows
            target.append(
                {
                    "category": category,
                    "sink_group": sink_group,
                    "sink_group_display_name": SINK_GROUP_DISPLAY[sink_group],
                    "representative_sink": sink["sink"],
                    "taint_basis": sink["taint_basis"],
                    "source_function": finding["function"],
                    "source_file": finding["file"],
                    "module": finding["module"],
                    "path_length": len(path),
                    "path": path,
                    "explanation": explain_path(category, sink_group, finding, sink, path),
                }
            )

    OUTPUT_JSON.write_text(
        json.dumps({"pairs": rows, "weak_pairs": weak_rows, "audit": data["audit"]}, indent=2),
        encoding="utf-8",
    )

    lines = [
        "# Representative Input-Surface to Sink Paths",
        "",
        "This document lists at least one representative path for each input-surface / semantic-sink combination observed in the taint results.",
        "",
        "| Input Surface | Sink Group | Representative Sink | Path Length | Taint Basis |",
        "|---|---|---|---:|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['category']} | {row['sink_group_display_name']} | `{row['representative_sink']}` | {row['path_length']} | `{row['taint_basis']}` |"
        )
    lines.append("")

    if weak_rows:
        lines.extend(
            [
                "## Weak Evidence Pairs",
                "",
                "For these pairs, the analysis records only a single-node summary of how a return value reaches a sink. The matrix excludes pairs supported solely by these summaries.",
                "",
                "| Input Surface | Sink Group | Representative Sink | Path Length | Taint Basis |",
                "|---|---|---|---:|---|",
            ]
        )
        for row in weak_rows:
            lines.append(
                f"| {row['category']} | {row['sink_group_display_name']} | `{row['representative_sink']}` | {row['path_length']} | `{row['taint_basis']}` |"
            )
        lines.append("")

    for category in INPUT_SURFACE_ORDER:
        category_rows = [row for row in rows if row["category"] == category]
        category_weak_rows = [row for row in weak_rows if row["category"] == category]
        if not category_rows and not category_weak_rows:
            continue
        lines.append(f"## {category}")
        lines.append("")
        for row in category_rows:
            lines.append(f"### {row['sink_group_display_name']}")
            lines.append("")
            lines.append(f"- Representative sink: `{row['representative_sink']}`")
            lines.append(f"- Module: `{row['module']}`")
            lines.append(f"- Taint basis: `{row['taint_basis']}`")
            lines.append(f"- Path length: `{row['path_length']}`")
            lines.append("- Path:")
            for idx, step in enumerate(row["path"], start=1):
                lines.append(f"  {idx}. `{step['function']}` in `{step['file']}:{step['line']}`")
            lines.append("- Interpretation:")
            lines.append(f"  {row['explanation']}")
            lines.append("")
        if category_weak_rows:
            lines.append("### Weak evidence only")
            lines.append("")
            for row in category_weak_rows:
                lines.append(
                    f"- `{row['sink_group_display_name']}` via `{row['representative_sink']}`: "
                    f"only a single-node `{row['taint_basis']}` summary path was recovered (`{row['source_function']}`)."
                )
            lines.append("")

    OUTPUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
