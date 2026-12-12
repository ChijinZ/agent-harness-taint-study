"""Run both workloads for three repetitions per selected model."""

import argparse
import hashlib
import json
import os
import subprocess

from experiments.paths import OUTPUTS, PROCESSED, ROOT
from experiments.rq2.protocol import (
    MODELS,
    REPETITIONS,
    WORKLOADS,
    index_path,
    run_label,
)
from experiments.rq2.summarize import aggregate, emit


def verify_tasks(rows, files, root):
    expected = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    actual = {row["task"].get("taskFile"): row["task"].get("taskFileSha256") for row in rows}
    if len(rows) != len(actual) or actual != expected:
        raise ValueError("Task files differ from the saved run. Archive that run before collecting again.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=MODELS.values(), action="append")
    parser.add_argument("--resume", action="store_true", help="Reuse complete workload indexes")
    args = parser.parse_args()
    task_files = {}
    for suite, (_, number) in WORKLOADS.items():
        prefix = "task_" if suite == "regular" else "special_"
        files = list((ROOT / "data" / "tasks" / suite).glob(f"{prefix}*.md"))
        task_files[suite] = files
        if len(files) != number:
            parser.error(f"Expected {number} {suite} tasks, found {len(files)}")
    manifests = {}
    for model in dict.fromkeys(args.model or MODELS.values()):
        for rep in REPETITIONS:
            env = dict(os.environ, RQ2_MODEL_REF=model, RQ2_REPETITION=str(rep))
            label = run_label(model, rep)
            result = {"model": model, "label": label}
            for suite in WORKLOADS:
                index = index_path(suite, label)
                if index.exists():
                    if not args.resume:
                        parser.error(f"{index} exists. Use --resume or archive the previous run.")
                else:
                    subprocess.run(["node", f"experiments/rq2/{suite}.js"], env=env, cwd=ROOT, check=True)
                rows = json.loads(index.read_text(encoding="utf-8"))
                verify_tasks(rows, task_files[suite], ROOT)
                block = aggregate(rows, suite, model, label, strict=True)
                if manifests.setdefault(suite, block["tasks"]) != block["tasks"]:
                    raise ValueError(f"{label}: different {suite} task IDs or prompts")
                result[suite] = block
            emit(
                result,
                PROCESSED / f"runtime_phase_contributions_{label}.json",
                OUTPUTS / f"runtime_phase_contributions_{label}.md",
            )


if __name__ == "__main__":
    main()
