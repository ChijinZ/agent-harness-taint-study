"""Track changes to every function on the paths reported by RQ1."""

from __future__ import annotations

import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

from experiments.paths import OPENCLAW_DIR, OUTPUTS, PROCESSED, RAW
from experiments.rq1.results import load_results

BETA_COMMIT = "197b8f7c3bec3bb34291a2404ff4a11579b66a08"
STUDY_REVISION = "c79c4ffbfb5797c1da45fd32a92def1d56b06835"
TAINT_JSON = PROCESSED / "external_input_surfaces_taint.json"
OUTPUT_JSON = PROCESSED / "input_surface_path_updates.json"
OUTPUT_REPORT = OUTPUTS / "input_surface_path_updates.md"
RAW_FUNCTION_CACHE = RAW / "input_surface_function_history_cache.json"


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def load_json(path: Path, default):
    if path.exists():
        return json.loads(path.read_text("utf-8"))
    return default


def save_json(path: Path, data) -> None:
    ensure_parent(path)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), "utf-8")
    temporary.replace(path)


def run_git(args: list[str]) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=OPENCLAW_DIR, text=True, encoding="utf-8", errors="replace"
    )


def load_path_functions() -> dict[str, dict]:
    taint = load_results(TAINT_JSON)
    functions: dict[str, dict] = {}
    for finding in taint.get("findings", []):
        category = finding["source_category"]
        for sink in finding.get("sinks", []):
            for path in sink.get("paths") or ([] if not sink.get("path") else [sink["path"]]):
                for step in path:
                    entry = functions.setdefault(
                        step["function"],
                        {
                            "function": step["function"],
                            "file": step["file"],
                            "line": step["line"],
                            "end_line": step.get("end_line", step["line"]),
                            "module": step["module"],
                            "categories": set(),
                            "semantic_sink_groups": set(),
                            "sinks": set(),
                        },
                    )
                    if (entry["file"], entry["line"]) != (step["file"], step["line"]):
                        raise ValueError(f"Inconsistent location for {step['function']}")
                    entry["categories"].add(category)
                    entry["semantic_sink_groups"].add(sink["semantic_sink_group"])
                    entry["sinks"].add(sink["sink"])
    for entry in functions.values():
        entry["categories"] = sorted(entry["categories"])
        entry["semantic_sink_groups"] = sorted(entry["semantic_sink_groups"])
        entry["sinks"] = sorted(entry["sinks"])
    return functions


def get_function_history(function_info: dict, cache: dict[str, object]) -> list[dict]:
    relpath = function_info["file"]
    start = function_info["line"]
    end = max(function_info["end_line"], start)
    revision = f"{BETA_COMMIT}..{STUDY_REVISION}"
    key = json.dumps([revision, relpath, start, end, function_info["function"]])
    if key not in cache:
        # Never parse diff lines as commit records or count a failed query as zero.
        output = run_git(
            [
                "log",
                revision,
                "-L",
                f"{start},{end}:{relpath}",
                "--no-patch",
                "--format=%H%x09%cs%x09%s",
            ]
        )
        commits = {}
        for line in output.splitlines():
            if line:
                sha, date, subject = line.split("\t", 2)
                if not re.fullmatch(r"[0-9a-f]{40}", sha):
                    raise ValueError(f"Invalid history record for {relpath}")
                commits[sha] = {"hash": sha, "date": date, "subject": subject}
        cache[key] = list(commits.values())
    return cache[key]


def top_count(size: int, percent: int) -> int:
    return (size * percent + 99) // 100


def pareto_metrics(items: list[dict]) -> dict:
    ranked = sorted(
        items,
        key=lambda item: (
            -item["updates"],
            item.get("function") or item.get("file") or item.get("category") or "",
        ),
    )
    total_items = len(ranked)
    total_value = sum(item["updates"] for item in ranked)
    top_n = top_count(total_items, 20)
    top_items = ranked[:top_n]
    top_value = sum(item["updates"] for item in top_items)

    threshold_count = 0
    threshold_value = 0
    if total_value > 0:
        target = (total_value * 4 + 4) // 5
        for item in ranked:
            threshold_count += 1
            threshold_value += item["updates"]
            if threshold_value >= target:
                break

    all_ids = {sha for row in ranked for sha in row["commit_ids"]}
    top_ids = {sha for row in top_items for sha in row["commit_ids"]}
    return {
        "distinct_commits": len(all_ids),
        "top_20_distinct_commits": len(top_ids),
        "top_20_distinct_share": len(top_ids) / len(all_ids) if all_ids else None,
        "total_items": total_items,
        "total_value": total_value,
        "top_20_percent_count": top_n,
        "top_20_percent_value": top_value,
        "top_20_percent_share": (top_value / total_value) if total_value else 0.0,
        "min_items_for_80_percent": threshold_count,
        "min_items_for_80_percent_share_of_items": (threshold_count / total_items) if total_items else 0.0,
        "top_items": [
            {"id": row.get("function", row.get("file")), "count": row["updates"]} for row in top_items[:20]
        ],
    }


def analyze():
    if not TAINT_JSON.is_file():
        raise SystemExit("Missing RQ1 results. Run npm run rq1 first.")
    if (
        not (OPENCLAW_DIR / ".git").exists()
        or run_git(["rev-parse", "--is-shallow-repository"]).strip() != "false"
    ):
        raise SystemExit("The history analysis requires a full OpenClaw Git checkout.")
    if run_git(["rev-parse", "HEAD"]).strip() != STUDY_REVISION:
        raise SystemExit(f"Check out the study revision {STUDY_REVISION} first.")
    run_git(["merge-base", "--is-ancestor", BETA_COMMIT, STUDY_REVISION])
    functions = load_path_functions()
    if not functions:
        raise ValueError("No functions in the supplied paths")
    function_cache = load_json(RAW_FUNCTION_CACHE, {})

    histories = {}
    for index, fn in enumerate(functions.values(), start=1):
        histories[fn["function"]] = get_function_history(fn, function_cache)
        if index % 50 == 0:
            save_json(RAW_FUNCTION_CACHE, function_cache)
    save_json(RAW_FUNCTION_CACHE, function_cache)
    all_commits = {c["hash"]: c for history in histories.values() for c in history}
    rows = []
    files = defaultdict(set)
    categories = defaultdict(list)
    for key, fn in functions.items():
        ids = sorted({c["hash"] for c in histories[key]})
        row = {**fn, "updates": len(ids), "commit_ids": ids}
        rows.append(row)
        files[fn["file"]].update(ids)
        for category in fn["categories"]:
            categories[category].append(row)
    file_rows = [
        {"file": f, "updates": len(ids), "commit_ids": sorted(ids)} for f, ids in sorted(files.items())
    ]
    metrics = pareto_metrics(rows)
    result = {
        "revision": STUDY_REVISION,
        "since_exclusive": BETA_COMMIT,
        "functions": rows,
        "files": file_rows,
        "commits": all_commits,
        "summary": {
            "distinct_commits": len(all_commits),
            "total_path_functions": len(rows),
            "total_path_files": len(file_rows),
            "pareto_updates": metrics,
            "file_level_pareto_updates": pareto_metrics(file_rows),
        },
        "categories": {key: pareto_metrics(group) for key, group in sorted(categories.items())},
    }
    save_json(OUTPUT_JSON, result)
    lines = [
        "# Changes to functions on input paths",
        "",
        f"Git range `{BETA_COMMIT}..{STUDY_REVISION}`.",
        "",
        (
            f"{len(all_commits)} distinct commits contributed {metrics['total_value']} updates "
            f"across {len(rows)} functions in {len(file_rows)} files."
        ),
        "Each commit counts once per function it changes. The ranking includes unchanged functions.",
        "",
    ]
    if all_commits:
        lines.extend(
            [
                (
                    f"The top {metrics['top_20_percent_count']} functions account for "
                    f"{metrics['top_20_percent_share']:.2%} of updates. They appear in "
                    f"{metrics['top_20_distinct_commits']} distinct commits ({metrics['top_20_distinct_share']:.2%})."
                ),
                "",
            ]
        )
    lines.extend(["| Surface | Functions | Updates | Distinct commits |", "|---|---:|---:|---:|"])
    for category, group in result["categories"].items():
        lines.append(
            f"| {category} | {group['total_items']} | {group['total_value']} | {group['distinct_commits']} |"
        )
    ensure_parent(OUTPUT_REPORT)
    OUTPUT_REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUTPUT_REPORT}")


if __name__ == "__main__":
    analyze()
