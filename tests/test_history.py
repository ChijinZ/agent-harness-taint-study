"""Exercise Git line history on a disposable six-line text file."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from experiments.reports.alberg import alberg_curve, full_population, share_at
from experiments.rq3 import history


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def git(self, *args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=self.root,
            text=True,
        ).strip()

    def commit(self, text, title):
        (self.root / "sample.txt").write_text(text)
        self.git("add", "sample.txt")
        self.git("commit", "-qm", title)
        return self.git("rev-parse", "HEAD")

    def test_full_history_and_plot(self):
        self.git("init", "-q")
        base = self.commit("a\nb\nc\nd\ne\nf\n", "base")
        first = self.commit("A\nB\nc\nd\ne\nf\n", "normal edit (#1)")
        last = self.commit("AA\nB\nC\nd\ne\nf\n", "fix wording (#2)")
        functions = {
            str(i): {
                "function": str(i),
                "file": "sample.txt",
                "line": i,
                "end_line": i,
                "categories": ["sample"],
                "sinks": ["out"],
            }
            for i in range(1, 7)
        }
        paths = {
            name: self.root / name
            for name in (
                "TAINT_JSON",
                "OUTPUT_JSON",
                "OUTPUT_REPORT",
                "RAW_FUNCTION_CACHE",
            )
        }
        paths["TAINT_JSON"].touch()
        with (
            patch.multiple(history, BETA_COMMIT=base, STUDY_REVISION=last, OPENCLAW_DIR=self.root, **paths),
            patch.object(history, "load_path_functions", return_value=functions),
        ):
            history.analyze()
            data = json.loads(paths["OUTPUT_JSON"].read_text())
        rows = full_population(data)
        self.assertEqual([r["updates"] for r in rows], [2, 1, 1, 0, 0, 0])
        self.assertEqual(set(data["commits"]), {first, last})
        self.assertEqual(data["summary"]["distinct_commits"], 2)
        self.assertEqual(data["summary"]["pareto_updates"]["top_20_distinct_share"], 1)
        self.assertEqual(data["files"][0]["updates"], 2)
        x, y = alberg_curve([r["updates"] for r in rows])
        self.assertEqual(share_at(x, y, 0.2), 0.75)
        self.assertEqual(data["summary"]["pareto_updates"]["top_20_percent_share"], 0.75)
        rows.pop()
        with self.assertRaisesRegex(ValueError, "Full function"):
            full_population(data)
