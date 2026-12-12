# Agent Harness Taint Study

Code and experiments for **Understanding External Input Surfaces in Agentic Systems: A Taint-Guided Study of OpenClaw**.

In OpenClaw, a message can start a task, a tool result can shape the next model call, and a scheduled event can wake the agent. We use taint analysis to follow these inputs to the code that builds prompts, updates the agent’s reasoning state, or controls execution. We then trace those paths as OpenClaw runs tasks and examine how the functions along them have changed over time.

The [static analyzer](src/analyze_external_inputs_taint.js) and [runtime instrumentation](src/runtime-instrumentation.patch) live in `src/`. The experiment scripts follow the paper's three research questions.

| Research question | Scripts | What to look for |
| --- | --- | --- |
| RQ1 · Where do external inputs enter OpenClaw? | [Input surfaces](experiments/rq1/) | Paths from each input surface to initial task input, reasoning state, and execution control |
| RQ2 · How much does each surface contribute during a run? | [Runtime tracing](experiments/rq2/) | Prompt token shares for the first and later model calls, plus execution control events |
| RQ3 · How often do functions on these paths change? | [Change history](experiments/rq3/) | The distribution of updates across functions and the distinct commits that touch them |

## Getting started

Run the commands below from the repository root on Linux with Git, ripgrep (`rg`), Node.js 22.16 or later, npm, and Python 3.12.

```bash
npm ci
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
npm test

git clone https://github.com/openclaw/openclaw.git openclaw
git -C openclaw checkout --detach c79c4ffbfb5797c1da45fd32a92def1d56b06835
```

The tests run offline using a temporary Git history and simulated model calls. Keep task files and traces in the local `data/` directory. Reports go to `outputs/`.

All three experiments use [OpenClaw at `c79c4ff`](https://github.com/openclaw/openclaw/commit/c79c4ffbfb5797c1da45fd32a92def1d56b06835). Run the static analysis (RQ1) and history analysis (RQ3) on the unmodified checkout. Only the runtime experiment (RQ2) needs the instrumentation patch.

## Follow an input through the code

```bash
TAINT_WORKERS=2 npm run rq1
```

Start with `outputs/input_surface_sink_matrix.md`. Each row pairs an input surface with a sink, a point in the code where the input can affect the agent. The matrix marks a pair as `observed` when the analysis finds a representative path. It excludes pairs supported only by a single-node summary of a returned value. To follow the path function by function, look up the same pair in `outputs/external_input_surface_representative_paths.md`.

The analyzer iterates until its function summaries stabilize. It records the iteration count in `data/processed/external_input_surfaces_taint.json`. If it reaches the limit set by `TAINT_MAX_ITERATIONS` (100 by default), the command stops before writing new results.

One function can have several candidate labels. The [results script](experiments/rq1/results.py) records separate counts for findings, distinct source functions and paths in `data/processed/source_counts.json`. Run `npm run rq1:reports` to rebuild the reports from an existing analysis.

## Trace changes through Git history

Run RQ3 on the full checkout before applying the runtime patch. The script follows each function's line range from the study revision back to the baseline, excluding the baseline commit `197b8f7`.

```bash
npm run rq3
```

Open `outputs/input_surface_path_updates.md` to compare update counts with distinct commits. A commit that touches two functions contributes one update to each. The Alberg curve ranks all path functions, including unchanged ones, and uses the first `ceil(N / 5)` functions for the top 20%. The report also gives the share of distinct commits touching that group.

## Trace a task at runtime

We used 23 tasks from [PinchBench](https://github.com/pinchbench/skill) for everyday work such as handling email and organizing files. We also designed CustomBench, a set of seven tasks that exercise behaviors such as waking the agent through a hook and recalling information across sessions.

### Build OpenClaw with tracing

Use pnpm 10.23.0 to build the instrumented checkout.

```bash
git -C openclaw apply --check ../src/runtime-instrumentation.patch
git -C openclaw apply ../src/runtime-instrumentation.patch
(cd openclaw && pnpm install --frozen-lockfile && pnpm build)
```

### Prepare the tasks

Write each task in Markdown with a `## Prompt` heading, a blank line, and the text to send to the agent. The runners read task files from two local directories.

- **Regular tasks (PinchBench)** go in `data/tasks/regular/task_*.md`. If a task requires input files, put them in `data/workspaces/<task-id>/`. The task ID is the filename without `.md`.
- **Special tasks (CustomBench)** go in `data/tasks/special/special_*.md`. The task ID determines how the runner submits the prompt.

<details>
<summary>Task metadata and special task formats</summary>

Optional front matter accepts `name` and `timeout_seconds`. A `## Expected Behavior` section can describe the expected outcome. The [special task runner](experiments/rq2/special.js) uses the front matter `id` or the filename stem to select the workflow.

| Task ID | Prompt format |
| --- | --- |
| `special_01_hook_wake_dispatch`, `special_02_hook_agent_routing` | The message to deliver |
| `special_03_persistent_recall` | One prompt in backticks under each of `### Session 1` and `### Session 2` |
| `special_04_memory_flush_pressure` | A sequence of prompts separated by a line containing `---` |
| `special_05_web_research_trace`, `special_06_browser_observation_trace` | A single prompt for the web research or browser task |
| `special_07_memory_flush_forced` | Two prompts separated by a line containing `---` |

</details>

### Configure the models

Set up a local OpenClaw profile with the layout below. Each runner copies these files into a fresh environment for every task.

```text
.tmp/openclaw-clean-run/
├── openclaw.json
└── .openclaw/
    ├── openclaw.json
    └── agents/main/agent/
        ├── models.json
        └── auth-profiles.json
```

Configure the model in `models.json` and supply credentials through the local profile or the provider’s environment variable (`MODELSTUDIO_API_KEY` or `GEMINI_API_KEY`). Web search tasks can use `BRAVE_API_KEY`.

### Run the three repetitions

```bash
npm run rq2
```

This command calls the configured providers for 30 tasks per model and repetition, or 360 task runs in total. Each task starts with a fresh workspace. The recall task uses two sessions in the same workspace and checks the session IDs in the traces.

| Provider | Model IDs | Seed |
| --- | --- | --- |
| `modelstudio` (Bailian) | `qwen3.5-plus`, `glm-5`, `kimi-k2.5` | Provider default |
| `google` | `gemini-3-flash-preview` | 1234 in each request |

Temperature and top-p use provider defaults. To run one model, use `npm run rq2 -- --model modelstudio/qwen3.5-plus`. With `--resume`, the runner checks the names and SHA-256 hashes of the current task files before reusing a saved workload.

The first Qwen repetition produces `outputs/runtime_phase_contributions_modelstudio_qwen3.5-plus_rep1.md`. To inspect one repetition with the individual runners, set `RQ2_MODEL_REF` and `RQ2_REPETITION` (1, 2 or 3), then run `npm run rq2:regular`, `npm run rq2:special` and `npm run rq2:summarize`. Each repetition has its own directory under `data/processed/`.

## Tables and figures

```bash
npm run export
```

The [report scripts](experiments/reports/) write tables to `outputs/tables/` and figures to `outputs/figures/`. The command lists any reports skipped because their inputs are missing.

| Output | Inputs |
| --- | --- |
| Table 2, surface and sink matrix | The RQ1 matrix |
| Tables 3 and 4, prompt shares and execution control | Both workload indexes for each model and repetition |
| Task-level prompt shares | The first Qwen3.5-Plus repetition |
| Alberg diagram | The complete RQ3 function list in `data/processed/input_surface_path_updates.json` |

Each task has one initial model call. Subsequent calls contribute to the reasoning stage, including calls from later sessions of the same task. The tracer estimates token counts from text length, using four characters per token and rounding up. Within a workload and stage, the prompt share for each surface is its total estimated tokens divided by all estimated prompt tokens. Execution events are summed by workload. The tables report the mean and sample standard deviation across three repetitions. The exporter checks that task IDs and prompts match across runs.

The OpenClaw code in the instrumentation patch is covered by the [upstream MIT license](src/OPENCLAW-LICENSE).
