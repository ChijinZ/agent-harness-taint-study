#!/usr/bin/env node

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const cp = require("node:child_process");

const {
  ROOT,
  OPENCLAW_DIR,
  MODEL_REF,
  MODEL_LABEL,
  STUDY_SETTINGS,
  MODEL_DIR_SUFFIX,
  DISABLE_TIMEOUT,
  taskFiles,
  prepareWorkspace,
  readText,
  writeText,
  resolveTemplateModelStudioKey,
  parseFrontmatter,
  extractSection,
  listTraceFiles,
  sleep,
} = require("./common.js");

const RUNS_DIR = path.join(ROOT, ".tmp", `rq2_task_runs${MODEL_DIR_SUFFIX}`);
const OUTPUT_DIR = path.join(ROOT, "data", "processed", `runtime_task_runs${MODEL_DIR_SUFFIX}`);

function loadTask(taskFile) {
  const raw = readText(taskFile);
  const content = raw.replace(/\r\n/g, "\n");
  const meta = parseFrontmatter(content);
  const canonicalId = path.basename(taskFile, ".md");
  return {
    taskFile,
    taskFileSha256: crypto.createHash("sha256").update(raw).digest("hex"),
    id: canonicalId,
    declaredId: meta.id || canonicalId,
    name: meta.name || path.basename(taskFile, ".md"),
    timeoutSeconds: Number(meta.timeout_seconds || 180),
    prompt: extractSection(content, "Prompt"),
    expectedBehavior: extractSection(content, "Expected Behavior"),
  };
}

function prepareHome(task) {
  const env = prepareWorkspace(RUNS_DIR, task);
  const fixtures = path.join(ROOT, "data", "workspaces", task.id);
  if (fs.existsSync(fixtures)) {
    fs.cpSync(fixtures, env.workspaceDir, { recursive: true });
  }
  return env;
}

function summarizeTrace(trace) {
  return {
    metadata: trace.metadata,
    status: trace.status,
    modelCallShareBySurface: trace.summary?.modelCallShareBySurface ?? {},
    modelCallTotalsBySurface: trace.summary?.modelCallTotalsBySurface ?? {},
    segmentsBySurface: trace.summary?.segmentsBySurface ?? {},
    executionEventsBySurface: trace.summary?.executionEventsBySurface,
    totalModelCallTokens: trace.summary?.totalModelCallTokens ?? 0,
    modelCalls: trace.modelCalls ?? [],
  };
}

function waitForChildExit(child, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (info = {}) => {
      if (settled) return;
      settled = true;
      resolve(info);
    };
    child.once("exit", (code, signal) => finish({ code, signal }));
    child.once("close", (code, signal) => finish({ code, signal }));
    setTimeout(() => finish({ code: child.exitCode, signal: child.signalCode }), timeoutMs);
  });
}

async function stopChildProcess(child, { termWaitMs = 2000, killWaitMs = 2000 } = {}) {
  if (!child || child.exitCode != null || child.killed) {
    return waitForChildExit(child, 50);
  }
  child.kill("SIGTERM");
  let result = await waitForChildExit(child, termWaitMs);
  if (child.exitCode == null && child.signalCode == null) {
    child.kill("SIGKILL");
    result = await waitForChildExit(child, killWaitMs);
  }
  return result;
}

async function runAgentPrompt(task, envSetup, sessionId, toNumber, effectiveTimeoutSeconds) {
  const command = [
    "node",
    path.join(OPENCLAW_DIR, "dist", "entry.js"),
    "agent",
    "--local",
    "--agent",
    "main",
    "--to",
    toNumber,
    "--session-id",
    sessionId,
    "--message",
    task.prompt,
    "--json",
  ];
  const child = cp.spawn(command[0], command.slice(1), {
    cwd: OPENCLAW_DIR,
    env: {
      ...process.env,
      MODELSTUDIO_API_KEY: process.env.MODELSTUDIO_API_KEY || resolveTemplateModelStudioKey(),
      BRAVE_API_KEY: process.env.BRAVE_API_KEY || "",
      NODE_USE_ENV_PROXY: "1",
      HOME: envSetup.homeDir,
      OPENCLAW_STUDY_GEMINI_SEED: STUDY_SETTINGS.seedSource === "request" ? String(STUDY_SETTINGS.seed) : "",
      OPENCLAW_CONFIG_PATH: path.join(envSetup.homeDir, "openclaw.json"),
      OPENCLAW_INPUT_SURFACE_TRACE_DIR: envSetup.traceDir,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += chunk.toString("utf8");
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });
  const started = Date.now();
  while (true) {
    const traceFiles = listTraceFiles(envSetup.traceDir);
    if (traceFiles.length > 0) {
      const tracePath = path.join(envSetup.traceDir, traceFiles[0]);
      const trace = JSON.parse(readText(tracePath));
      if (trace?.metadata?.finalizedBy) {
        const childResult = await stopChildProcess(child);
        return {
          result: {
            status: childResult.code,
            traceFinalized: true,
            signal: childResult.signal,
            stdout,
            stderr,
          },
          tracePath,
          trace,
        };
      }
    }
    if (child.exitCode != null || child.signalCode != null) {
      const traceFiles = listTraceFiles(envSetup.traceDir);
      const tracePath = traceFiles.length ? path.join(envSetup.traceDir, traceFiles[0]) : null;
      const trace = tracePath ? JSON.parse(readText(tracePath)) : null;
      return {
        result: {
          status: child.exitCode,
          signal: child.signalCode,
          stdout,
          stderr,
        },
        tracePath,
        trace,
      };
    }
    if (effectiveTimeoutSeconds != null && Date.now() - started > effectiveTimeoutSeconds * 1000) {
      const childResult = await stopChildProcess(child);
      const traceFiles = listTraceFiles(envSetup.traceDir);
      const tracePath = traceFiles.length ? path.join(envSetup.traceDir, traceFiles[0]) : null;
      const trace = tracePath ? JSON.parse(readText(tracePath)) : null;
      return {
        result: {
          status: childResult.code,
          timedOut: true,
          signal: childResult.signal,
          stdout,
          stderr,
        },
        tracePath,
        trace,
      };
    }
    await sleep(1000);
  }
}

async function runTask(task) {
  const effectiveTimeoutSeconds = DISABLE_TIMEOUT ? null : task.timeoutSeconds;
  const envSetup = prepareHome(task);
  const sessionId = crypto.randomUUID();
  const toNumber = `+1555555${String(Math.floor(Math.random() * 10000)).padStart(4, "0")}`;
  const { result, tracePath, trace } = await runAgentPrompt(
    task,
    envSetup,
    sessionId,
    toNumber,
    effectiveTimeoutSeconds,
  );

  if (listTraceFiles(envSetup.traceDir).length !== 1) {
    throw new Error(`${task.id} requires exactly one regular trace`);
  }
  const output = {
    task: {
      id: task.id,
      declaredId: task.declaredId,
      name: task.name,
      modelRef: MODEL_REF,
      modelLabel: MODEL_LABEL,
      settings: STUDY_SETTINGS,
      prompt: task.prompt,
      expectedBehavior: task.expectedBehavior,
      timeoutSeconds: task.timeoutSeconds,
      effectiveTimeoutSeconds,
      taskFile: path.relative(ROOT, task.taskFile),
      taskFileSha256: task.taskFileSha256,
    },
    run: {
      sessionId,
      toNumber,
      exitCode: result.status,
      traceFinalized: Boolean(result.traceFinalized),
      timedOut: Boolean(result.timedOut),
      signal: result.signal,
      stdout: result.stdout,
      stderr: result.stderr,
      tracePath: tracePath ? path.relative(ROOT, tracePath) : null,
      workspaceDir: path.relative(ROOT, envSetup.workspaceDir),
    },
    trace: trace ? summarizeTrace(trace) : null,
  };

  writeText(
    path.join(OUTPUT_DIR, `${task.id}.json`),
    `${JSON.stringify(output, null, 2)}\n`,
  );
  return output;
}

async function main() {
  const files = taskFiles("regular");
  if (STUDY_SETTINGS.repetition && fs.existsSync(path.join(OUTPUT_DIR, "index.json"))) {
    throw new Error(`Run ${MODEL_LABEL} already exists. Archive it before rerunning.`);
  }
  const outputs = [];
  for (const taskFile of files) {
    const output = await runTask(loadTask(taskFile));
    outputs.push(output);
    process.stdout.write(
      `${JSON.stringify({
        task: output.task.id,
        exitCode: output.run.exitCode,
        signal: output.run.signal,
        tracePath: output.run.tracePath,
      })}\n`,
    );
  }
  writeText(path.join(OUTPUT_DIR, "index.json"), `${JSON.stringify(outputs, null, 2)}\n`);
  process.stdout.write(`${JSON.stringify(outputs.map((o) => ({
    task: o.task.id,
    exitCode: o.run.exitCode,
    tracePath: o.run.tracePath,
    workspaceDir: o.run.workspaceDir,
    modelCallShareBySurface: o.trace?.modelCallShareBySurface ?? null,
  })), null, 2)}\n`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
