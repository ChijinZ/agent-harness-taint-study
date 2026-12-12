"""Offline checks for the counting rules and repeated measures."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from experiments.reports.repetitions import format_pair, from_indexes, workload_rows
from experiments.rq1.results import counts
from experiments.rq2 import protocol
from experiments.rq2.summarize import aggregate, task_measurements

UI = "user_interaction_inputs"
CFG = "configuration_inputs"
RECALL = "special_03_persistent_recall"


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.step = {"file": "sample.ts", "line": 1, "function": "sample"}
        self.findings = [
            dict(**self.step, source_category=surface, sinks=[{"sink": "output", "path": [self.step]}])
            for surface in [UI, CFG]
        ]

    def test_distinct_sources(self):
        self.assertEqual(
            counts(self.findings),
            {
                "findings": 2,
                "distinct_source_functions": 1,
                "functions_with_multiple_labels": 1,
                "candidate_paths": 2,
            },
        )


def task(ref, rep, name, suite="regular"):
    label = protocol.run_label(ref, rep)
    provider, model = ref.split("/")
    settings = {
        "repetition": rep,
        "seed": 1234 if provider == "google" else None,
        "seedSource": "request" if provider == "google" else "provider default",
    }
    row = {
        "task": {"id": name, "prompt": name, "modelRef": ref, "modelLabel": label, "settings": settings},
        "run": {},
    }
    events = dict.fromkeys(protocol.SURFACES, 0)
    events[CFG] = rep

    def call(i):
        return {
            "index": i,
            "at": f"2026-01-01T00:00:0{i}.000Z",
            "provider": provider,
            "modelId": model,
            "estimatedTokensBySurface": {UI: rep * i},
            "estimatedPromptTokens": 10,
        }

    def trace(session, calls):
        return {
            "status": "ok",
            "metadata": {"sessionId": session},
            "modelCalls": calls,
            "executionEventsBySurface": events,
        }

    if suite == "regular":
        row["trace"] = trace("one", [call(1), call(2)])
    elif name in (RECALL, "special_07_memory_flush_forced"):
        row["traces"] = [
            {"summary": trace("two", [dict(call(2), index=1)])},
            {"summary": trace("one", [call(1)])},
        ]
    else:
        row["traces"] = [{"summary": trace("one", [call(1), call(2)])}]
    return row


class RuntimeTests(unittest.TestCase):
    ref = next(iter(protocol.MODELS.values()))
    label = protocol.run_label(ref, 1)

    def test_stage_weighting_and_residual(self):
        rows = [task(self.ref, 1, i) for i in ("one", "two")]
        rows[1]["trace"]["modelCalls"][0]["estimatedPromptTokens"] = 90
        result = aggregate(rows, "regular", self.ref, self.label)
        self.assertEqual(result["first_call_share_by_surface"][UI]["share"], 0.02)
        self.assertEqual(result["later_call_share_by_surface"][UI]["share"], 0.2)
        self.assertEqual(result["execution_events"][CFG], 2)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            aggregate(rows * 2, "regular", self.ref, self.label)

    def test_recall_has_one_initial_call_and_distinct_sessions(self):
        row = task(self.ref, 1, RECALL, "special")
        result = aggregate([row], "special", self.ref, self.label)
        self.assertEqual(result["first_call_share_by_surface"][UI]["share"], 0.1)
        self.assertEqual(result["later_call_share_by_surface"][UI]["share"], 0.2)
        self.assertEqual(result["execution_events"][CFG], 2)
        row["traces"][0]["summary"]["metadata"]["sessionId"] = "one"
        with self.assertRaisesRegex(ValueError, "distinct"):
            task_measurements(row, "special", self.ref, self.label)

    def test_provider_default_is_not_an_explicit_seed(self):
        rows = [task(self.ref, 1, f"task_{i}") for i in range(23)]
        rows[0]["task"]["settings"]["seed"] = 1234
        with self.assertRaisesRegex(ValueError, "settings"):
            aggregate(rows, "regular", self.ref, self.label, strict=True)

    def test_incomplete_traces_rejected(self):
        for invalid in [
            {"status": "error"},
            {"executionEventsBySurface": {}},
            {"modelCalls": []},
            {"metadata": {"stopReason": "error"}},
        ]:
            row = task(self.ref, 1, "one")
            row["trace"].update(invalid)
            with self.assertRaises(ValueError):
                task_measurements(row, "regular", self.ref, self.label)
        row = task(self.ref, 1, "one")
        row["run"]["timedOut"] = True
        with self.assertRaises(ValueError):
            task_measurements(row, "regular", self.ref, self.label)

    def test_three_independent_repetitions(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(protocol, "PROCESSED", Path(tmp)):
            for ref in protocol.MODELS.values():
                for rep in protocol.REPETITIONS:
                    for suite, (_, size) in protocol.WORKLOADS.items():
                        names = (
                            sorted(protocol.SPECIAL_IDS)
                            if suite == "special"
                            else [f"task_{i}" for i in range(size)]
                        )
                        rows = [task(ref, rep, i, suite) for i in names]
                        output = protocol.index_path(suite, protocol.run_label(ref, rep))
                        output.parent.mkdir()
                        output.write_text(json.dumps(rows))
            prompt, control = from_indexes()
            self.assertEqual(workload_rows(prompt, is_prompt=True)[0][2], "20.00 ± 10.00")
            self.assertEqual(workload_rows(control, is_prompt=False)[0][2], "46.00 ± 23.00")
            rows[0]["task"]["prompt"] = "changed"
            output.write_text(json.dumps(rows))
            with self.assertRaisesRegex(ValueError, "prompts"):
                from_indexes()
            output.unlink()
            with self.assertRaises(FileNotFoundError):
                from_indexes()
            with self.assertRaises(ValueError):
                format_pair([1, 2])
