"""Use a local CLI stand-in to check that each runner records the study settings."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from experiments.paths import ROOT
from experiments.rq2.collect import verify_tasks
from experiments.rq2.protocol import SURFACES
from experiments.rq2.summarize import task_measurements


class RunnerTests(unittest.TestCase):
    def test_cli_uses_separate_sessions_and_passes_seed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        drivers = root / "experiments/rq2"
        drivers.mkdir(parents=True)
        for script in (ROOT / "experiments/rq2").glob("*.js"):
            shutil.copy(script, drivers)
        home = root / ".tmp/openclaw-clean-run"
        agent = home / ".openclaw/agents/main/agent"
        agent.mkdir(parents=True)
        for filename in (
            home / "openclaw.json",
            home / ".openclaw/openclaw.json",
            agent / "models.json",
            agent / "auth-profiles.json",
        ):
            filename.write_text("{}")
        cli = root / "openclaw/dist/entry.js"
        cli.parent.mkdir(parents=True)
        cli.write_text("""
const fs = require("node:fs");
const path = require("node:path");
const env = process.env;
const sessionId = process.argv[process.argv.indexOf("--session-id")+1];
if (env.OPENCLAW_STUDY_GEMINI_SEED !== "1234") throw Error("Seed missing");
const trace = {
  metadata: {sessionId, finalizedBy: "fixture"},
  status: "ok",
  modelCalls: [{index:1,at:new Date().toISOString(),provider:"google",modelId:"gemini-3-flash-preview",
               estimatedPromptTokens:2,estimatedTokensBySurface:{user_interaction_inputs:1}}],
  summary: {executionEventsBySurface: JSON.parse(env.FIXTURE_EVENTS)}
};
fs.writeFileSync(path.join(env.OPENCLAW_INPUT_SURFACE_TRACE_DIR,sessionId + ".json"),JSON.stringify(trace));
""")
        ref = "google/gemini-3-flash-preview"
        label = ref.replace("/", "_")
        env = {
            "PATH": os.environ["PATH"],
            "RQ2_MODEL_REF": ref,
            "FIXTURE_EVENTS": json.dumps(dict.fromkeys(SURFACES, 0)),
        }
        for suite, name, prompt, prefix in [
            ("regular", "task_01", "one", "runtime_task_runs"),
            (
                "special",
                "special_03_persistent_recall",
                "### Session 1\n`one`\n### Session 2\n`two`",
                "runtime_special_task_runs",
            ),
        ]:
            path = root / "data/tasks" / suite / f"{name}.md"
            path.parent.mkdir(parents=True)
            path.write_text("## Prompt\n\n" + prompt + "\n")
            run = subprocess.run(
                ["node", drivers / f"{suite}.js"],
                cwd=root,
                env=env,
                check=False,
                timeout=20,
                text=True,
                capture_output=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            (row,) = json.loads((root / f"data/processed/{prefix}_{label}/index.json").read_text())
            verify_tasks([row], [path], root)
            path.write_text("## Prompt\n\nDifferent task text\n")
            with self.assertRaisesRegex(ValueError, "Task files differ"):
                verify_tasks([row], [path], root)
            calls, _ = task_measurements(row, suite, ref, label)
            self.assertEqual(len(calls), 1 if suite == "regular" else 2)
