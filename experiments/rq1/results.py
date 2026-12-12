"""Count findings, distinct source locations and paths in one analysis run."""

import hashlib
import json
from collections import defaultdict

from experiments.paths import PROCESSED

AUDIT = PROCESSED / "source_counts.json"


def source_key(finding):
    return (finding["file"], finding["line"], finding["function"])


def counts(findings):
    grouped = defaultdict(set)
    for finding in findings:
        grouped[source_key(finding)].add(finding["source_category"])
    return {
        "findings": len(findings),
        "distinct_source_functions": len(grouped),
        "functions_with_multiple_labels": sum(len(labels) > 1 for labels in grouped.values()),
        "candidate_paths": sum(
            len(s.get("paths") or ([s["path"]] if s.get("path") else []))
            for f in findings
            for s in f["sinks"]
        ),
    }


def load_results(path, *, write_audit=False):
    raw = path.read_bytes()
    data = json.loads(raw)
    summary = data["summary"]
    if summary.get("converged") is False:
        raise ValueError("Analysis stopped before convergence")
    data["audit"] = {
        **counts(data["findings"]),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "converged": summary.get("converged"),
        "iterations": summary.get("iterations"),
    }
    if write_audit:
        AUDIT.write_text(json.dumps(data["audit"], indent=2) + "\n", encoding="utf-8")
        print(json.dumps(data["audit"]))
    return data
