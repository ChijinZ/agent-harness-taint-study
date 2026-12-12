"""Compute workload statistics for a single repetition from task traces."""

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path

from experiments.paths import OUTPUTS, PROCESSED
from experiments.rq2.protocol import (
    SPECIAL_IDS,
    SURFACES,
    WORKLOADS,
    index_path,
    run_label,
)


def nonnegative(value):
    if type(value) is not int or value < 0:
        raise ValueError(f"Invalid count {value!r}")
    return value


def task_measurements(row, suite, model_ref, label):
    task = row["task"]
    name = task["id"]
    if task["modelRef"] != model_ref or task["modelLabel"] != label:
        raise ValueError(f"{name}: model or run label mismatch")
    run = row["run"]
    for step in [run, *run.get("steps", []), run.get("gatewayCall"), run.get("seedStep")]:
        if step and (
            step.get("timedOut")
            or step.get("exitCode") not in (0, None)
            or (step.get("signal") and not step.get("traceFinalized"))
        ):
            raise ValueError(f"{name}: failed or incomplete task")
    traces = [row["trace"]] if suite == "regular" else [entry["summary"] for entry in row["traces"]]
    if not traces or any(not t or not t.get("modelCalls") for t in traces):
        raise ValueError(f"{name}: missing model calls")
    if name == "special_04_memory_flush_pressure" and len(traces) != len(task["prompt"].split("\n---\n")):
        raise ValueError(f"{name}: expected a trace for each step")
    if name == "special_07_memory_flush_forced" and len(traces) != 2:
        raise ValueError(f"{name}: expected two traces")
    if name == "special_03_persistent_recall":
        ids = {t["metadata"].get("sessionId") for t in traces}
        if len(traces) != 2 or len(ids) != 2 or not all(ids):
            raise ValueError(f"{name}: expected two distinct recorded sessions")
    calls = []
    events = Counter()
    for trace in traces:
        if trace.get("status") not in ("completed", "ok") or trace.get("metadata", {}).get("stopReason") in (
            "error",
            "aborted",
        ):
            raise ValueError(f"{name}: unsuccessful trace")
        if set(trace.get("executionEventsBySurface", {})) != set(SURFACES):
            raise ValueError(f"{name}: incomplete event counters")
        batch = trace["modelCalls"]
        if [c["index"] for c in batch] != list(range(1, len(batch) + 1)):
            raise ValueError(f"{name}: incomplete model call sequence")
        for call in batch:
            if f"{call['provider']}/{call['modelId']}" != model_ref:
                raise ValueError(f"{name}: unexpected provider or model")
            if set(call["estimatedTokensBySurface"]) - set(SURFACES):
                raise ValueError(f"{name}: unknown input surface")
            nonnegative(call["estimatedPromptTokens"])
            for value in call["estimatedTokensBySurface"].values():
                nonnegative(value)
        calls.extend(batch)
        events.update({k: nonnegative(v) for k, v in trace["executionEventsBySurface"].items()})
    # Each task contributes exactly one initial call, including multi-trace tasks.
    if len(traces) > 1:
        calls.sort(key=lambda call: call["at"])
    return calls, events


def aggregate(rows, suite, model_ref, label, strict=False):
    expected = WORKLOADS[suite][1]
    if not rows or (strict and len(rows) != expected):
        raise ValueError(f"{suite}: expected {expected} tasks, got {len(rows)}")
    counts = {phase: Counter() for phase in ("first", "later")}
    totals = Counter()
    events = Counter()
    tasks = {}
    for row in rows:
        task = row["task"]
        name = task["id"]
        if strict:
            settings = task["settings"]
            source = "request" if model_ref.startswith("google/") else "provider default"
            if (
                run_label(model_ref, settings["repetition"]) != label
                or settings["seed"] != (1234 if source == "request" else None)
                or settings["seedSource"] != source
            ):
                raise ValueError(f"{name}: inconsistent repetition settings")
        if name in tasks:
            raise ValueError(f"Duplicate task {name}")
        tasks[name] = hashlib.sha256(task["prompt"].encode()).hexdigest()
        calls, control = task_measurements(row, suite, model_ref, label)
        events.update(control)
        for i, call in enumerate(calls):
            phase = "first" if i == 0 else "later"
            totals[phase] += call["estimatedPromptTokens"]
            counts[phase].update(call["estimatedTokensBySurface"])
    if strict and suite == "special" and tasks.keys() != SPECIAL_IDS:
        raise ValueError("Unexpected CustomBench task list")
    result = {"tasks": tasks, "execution_events": dict(events)}
    for phase, values in counts.items():
        total = totals[phase]
        if not total:
            raise ValueError(f"{suite}: no prompt tokens for the {phase} stage")
        result[f"{phase}_call_total_tokens"] = total
        result[f"{phase}_call_share_by_surface"] = {
            key: {"estimatedTokens": values[key], "share": values[key] / total} for key in SURFACES
        }
    return result


def summarize(model_ref, label, directories=None, strict=False):
    result = {"model": model_ref, "label": label}
    for suite in WORKLOADS:
        directory = (directories or {}).get(suite)
        path = directory / "index.json" if directory else index_path(suite, label)
        rows = json.loads(path.read_text(encoding="utf-8"))
        result[suite] = aggregate(rows, suite, model_ref, label, strict)
    return result


def emit(result, out_json, out_md):
    lines = [f"# Runtime contributions for {result['label']}", ""]
    for suite, (title, _) in WORKLOADS.items():
        block = result[suite]
        lines.extend([f"## {title}", "", "|Surface|First call|Later calls|Events|", "|---|---:|---:|---:|"])
        for surface in SURFACES:
            first, later = [
                block[f"{phase}_call_share_by_surface"][surface]["share"] for phase in ("first", "later")
            ]
            lines.append(f"|{surface}|{first:.2%}|{later:.2%}|{block['execution_events'].get(surface, 0)}|")
        lines.append("")
    for path, text in [(out_json, json.dumps(result, indent=2)), (out_md, "\n".join(lines))]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
        print(f"Wrote {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--regular-dir", type=Path)
    parser.add_argument("--special-dir", type=Path)
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args()
    model = os.getenv("RQ2_MODEL_REF") or "modelstudio/qwen3.5-plus"
    if rep := os.getenv("RQ2_REPETITION"):
        label = run_label(model, int(rep))
    else:
        label = re.sub(r"[^A-Za-z0-9._-]+", "_", os.getenv("RQ2_MODEL_LABEL") or model.replace("/", "_"))
    if not rep and re.search(r"_rep[123]$", label):
        parser.error("Numbered labels are reserved for RQ2_REPETITION")
    result = summarize(
        model, label, {"regular": args.regular_dir, "special": args.special_dir}, strict=bool(rep)
    )
    emit(
        result,
        args.out_json or PROCESSED / f"runtime_phase_contributions_{label}.json",
        args.out_md or OUTPUTS / f"runtime_phase_contributions_{label}.md",
    )


if __name__ == "__main__":
    main()
