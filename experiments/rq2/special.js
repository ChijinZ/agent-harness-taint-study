#!/usr/bin/env node

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const cp = require("node:child_process");
const http = require("node:http");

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

const RUNS_DIR = path.join(ROOT, ".tmp", `rq2_special_task_runs${MODEL_DIR_SUFFIX}`);
const OUTPUT_DIR = path.join(ROOT, "data", "processed", `runtime_special_task_runs${MODEL_DIR_SUFFIX}`);

function loadTask(taskFile) {
  const raw = readText(taskFile);
  const content = raw.replace(/\r\n/g, "\n");
  const meta = parseFrontmatter(content);
  const id = meta.id || path.basename(taskFile, ".md");
  const prompt = extractSection(content, "Prompt");
  const steps = prompt.split(/\n---\n/).map((step) => step.trim()).filter(Boolean);
  if (id === "special_07_memory_flush_forced" && steps.length !== 2) {
    throw new Error(`Expected two prompt steps separated by --- in ${taskFile}`);
  }
  return {
    taskFile,
    taskFileSha256: crypto.createHash("sha256").update(raw).digest("hex"),
    id,
    steps,
    name: meta.name || path.basename(taskFile, ".md"),
    category: meta.category || "special",
    timeoutSeconds: Number(meta.timeout_seconds || 300),
    targets: Array.isArray(meta.targets) ? meta.targets : [],
    sessions: Array.isArray(meta.sessions) ? meta.sessions : [],
    prompt,
    expectedBehavior: extractSection(content, "Expected Behavior"),
  };
}

function prepareHome(task) {
  const gatewayPort = 19000 + Math.floor(Math.random() * 1000);
  const gatewayToken = crypto.randomBytes(16).toString("hex");
  const hookToken = crypto.randomBytes(16).toString("hex");

  const mutate = (raw) => {
    raw.gateway = {
      ...(raw.gateway || {}),
      port: gatewayPort,
      mode: "local",
      bind: "loopback",
      auth: {
        mode: "token",
        token: gatewayToken,
      },
    };
    if (
      task.id === "special_01_hook_wake_dispatch" ||
      task.id === "special_02_hook_agent_routing" ||
      task.id === "special_04_memory_flush_pressure" ||
      task.id === "special_07_memory_flush_forced"
    ) {
      raw.hooks = {
        ...(raw.hooks || {}),
        enabled: true,
        token: hookToken,
        path: "/hooks",
        allowRequestSessionKey: true,
      };
    }
    if (
      task.id === "special_04_memory_flush_pressure" ||
      task.id === "special_07_memory_flush_forced"
    ) {
      if (!raw.agents) raw.agents = {};
      if (!raw.agents.defaults) raw.agents.defaults = {};
      raw.agents.defaults.compaction = {
        ...(raw.agents.defaults.compaction || {}),
        memoryFlush: {
          ...(raw.agents.defaults.compaction?.memoryFlush || {}),
          enabled: true,
          forceFlushTranscriptBytes: 256,
        },
      };
    }
  };

  return { ...prepareWorkspace(RUNS_DIR, task, mutate), gatewayPort, gatewayToken, hookToken };
}

function baseEnv(homeDir, traceDir) {
  return {
    ...process.env,
    MODELSTUDIO_API_KEY: process.env.MODELSTUDIO_API_KEY || resolveTemplateModelStudioKey(),
    HOME: homeDir,
    OPENCLAW_STUDY_GEMINI_SEED: STUDY_SETTINGS.seedSource === "request" ? String(STUDY_SETTINGS.seed) : "",
    OPENCLAW_CONFIG_PATH: path.join(homeDir, "openclaw.json"),
    OPENCLAW_INPUT_SURFACE_TRACE_DIR: traceDir,
    NODE_USE_ENV_PROXY: "1",
  };
}

function spawnSyncTimeoutOptions(timeoutSeconds) {
  if (DISABLE_TIMEOUT) return {};
  return { timeout: timeoutSeconds * 1000 };
}

async function runAgentPrompt({ homeDir, traceDir, prompt, sessionId, timeoutSeconds, extraEnv }) {
  const toNumber = `+1555555${String(Math.floor(Math.random() * 10000)).padStart(4, "0")}`;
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
    prompt,
    "--json",
  ];
  const existing = new Set(listTraceFiles(traceDir));
  const child = cp.spawn(command[0], command.slice(1), {
    cwd: OPENCLAW_DIR,
    env: { ...baseEnv(homeDir, traceDir), ...extraEnv },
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
    const traceFiles = listTraceFiles(traceDir).filter((file) => !existing.has(file));
    if (traceFiles.length) {
      const tracePath = path.join(traceDir, traceFiles[traceFiles.length - 1]);
      const trace = JSON.parse(readText(tracePath));
      if (trace?.metadata?.finalizedBy) {
        const childResult = await stopChildProcess(child);
        return {
          toNumber,
          result: {
            status: childResult.code,
            traceFinalized: true,
            signal: childResult.signal,
            stdout,
            stderr,
          },
        };
      }
    }
    if (child.exitCode != null || child.signalCode != null) {
      return {
        toNumber,
        result: {
          status: child.exitCode,
          signal: child.signalCode,
          stdout,
          stderr,
        },
      };
    }
    if (!DISABLE_TIMEOUT && Date.now() - started > timeoutSeconds * 1000) {
      const childResult = await stopChildProcess(child);
      return {
        toNumber,
        result: {
          status: childResult.code,
          timedOut: true,
          signal: childResult.signal,
          stdout,
          stderr,
        },
      };
    }
    await sleep(1000);
  }
}

function runGatewayRpc({
  homeDir,
  traceDir,
  gatewayPort,
  gatewayToken,
  method,
  params,
  timeoutSeconds,
  extraEnv,
}) {
  const command = [
    "node",
    path.join(OPENCLAW_DIR, "dist", "entry.js"),
    "gateway",
    "call",
    method,
    "--url",
    `ws://127.0.0.1:${gatewayPort}`,
    "--token",
    gatewayToken,
    "--json",
    "--params",
    JSON.stringify(params),
  ];
  const result = cp.spawnSync(command[0], command.slice(1), {
    cwd: OPENCLAW_DIR,
    env: { ...baseEnv(homeDir, traceDir), ...extraEnv },
    encoding: "utf8",
    ...spawnSyncTimeoutOptions(timeoutSeconds),
    maxBuffer: 50 * 1024 * 1024,
  });
  return { result };
}

function readTrace(traceDir, traceFileName) {
  if (!traceFileName) return null;
  return JSON.parse(readText(path.join(traceDir, traceFileName)));
}

function summarizeTrace(trace) {
  if (!trace) return null;
  return {
    metadata: trace.metadata,
    status: trace.status,
    modelCallShareBySurface: trace.summary?.modelCallShareBySurface ?? {},
    modelCallTotalsBySurface: trace.summary?.modelCallTotalsBySurface ?? {},
    segmentsBySurface: trace.summary?.segmentsBySurface ?? {},
    executionEvents: trace.summary?.executionEvents ?? [],
    executionEventsBySurface: trace.summary?.executionEventsBySurface,
    executionEventLabelsBySurface: trace.summary?.executionEventLabelsBySurface ?? {},
    executionControlSurfacesPresent: trace.summary?.executionControlSurfacesPresent ?? {},
    firstExecutionControlEvent: trace.summary?.firstExecutionControlEvent ?? null,
    totalModelCallTokens: trace.summary?.totalModelCallTokens ?? 0,
    modelCalls: trace.modelCalls ?? [],
  };
}

function waitForPort(host, port, timeoutMs) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tryOnce = () => {
      const req = http.request({ host, port, path: "/", method: "GET", timeout: 1000 }, (res) => {
        res.resume();
        resolve();
      });
      req.on("error", () => {
        if (Date.now() - started > timeoutMs) {
          reject(new Error(`Timed out waiting for ${host}:${port}`));
          return;
        }
        setTimeout(tryOnce, 500);
      });
      req.on("timeout", () => req.destroy());
      req.end();
    };
    tryOnce();
  });
}

function waitForChildExit(child, timeoutMs) {
  return new Promise((resolve) => {
    if (!child) {
      resolve({ code: null, signal: null });
      return;
    }
    if (child.exitCode != null || child.signalCode != null) {
      resolve({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    let settled = false;
    const finish = (result = { code: child.exitCode, signal: child.signalCode }) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    child.once("exit", (code, signal) => finish({ code, signal }));
    child.once("close", (code, signal) => finish({ code, signal }));
    setTimeout(() => finish({ code: child.exitCode, signal: child.signalCode }), timeoutMs);
  });
}

async function stopChildProcess(child, { termWaitMs = 2000, killWaitMs = 2000 } = {}) {
  if (!child || child.exitCode != null || child.killed) {
    return await waitForChildExit(child, 50);
  }
  child.kill("SIGTERM");
  let result = await waitForChildExit(child, termWaitMs);
  if (child.exitCode == null) {
    child.kill("SIGKILL");
    result = await waitForChildExit(child, killWaitMs);
  }
  return result;
}

async function waitForNoSessionLocks(homeDir, timeoutMs) {
  const sessionsDir = path.join(homeDir, ".openclaw", "agents", "main", "sessions");
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const locks = fs.existsSync(sessionsDir)
      ? fs.readdirSync(sessionsDir).filter((name) => name.endsWith(".lock"))
      : [];
    if (locks.length === 0) {
      return;
    }
    await sleep(500);
  }
  throw new Error("Session did not finish before the next step");
}

async function waitForTraceCount(traceDir, expectedCount, timeoutMs) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (listTraceFiles(traceDir).length >= expectedCount) {
      return;
    }
    await sleep(500);
  }
  throw new Error(`Expected ${expectedCount} traces before timeout`);
}

function waitForHookRoute(host, port, basePath, timeoutMs) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tryOnce = () => {
      const req = http.request(
        { host, port, path: `${basePath}/wake`, method: "GET", timeout: 1000 },
        (res) => {
          res.resume();
          if (res.statusCode === 401 || res.statusCode === 405 || res.statusCode === 400) {
            resolve();
            return;
          }
          if (Date.now() - started > timeoutMs) {
            reject(new Error(`Timed out waiting for hook route ${basePath}/wake`));
            return;
          }
          setTimeout(tryOnce, 500);
        },
      );
      req.on("error", () => {
        if (Date.now() - started > timeoutMs) {
          reject(new Error(`Timed out waiting for hook route ${basePath}/wake`));
          return;
        }
        setTimeout(tryOnce, 500);
      });
      req.on("timeout", () => req.destroy());
      req.end();
    };
    tryOnce();
  });
}

function postJson({ host, port, path: reqPath, token, body }) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(body), "utf8");
    const req = http.request(
      {
        host,
        port,
        path: reqPath,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(data.length),
          Authorization: `Bearer ${token}`,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`Hook returned HTTP ${res.statusCode}`));
            return;
          }
          resolve({
            statusCode: res.statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    req.write(data);
    req.end();
  });
}

async function runHookTask(task, envSetup) {
  const env = {
    ...baseEnv(envSetup.homeDir, envSetup.traceDir),
    BRAVE_API_KEY: process.env.BRAVE_API_KEY || "",
  };
  const gateway = cp.spawn(
    "node",
    [path.join(OPENCLAW_DIR, "dist", "entry.js"), "gateway", "run", "--allow-unconfigured"],
    {
      cwd: OPENCLAW_DIR,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let gatewayStdout = "";
  let gatewayStderr = "";
  gateway.stdout.on("data", (chunk) => {
    gatewayStdout += chunk.toString("utf8");
  });
  gateway.stderr.on("data", (chunk) => {
    gatewayStderr += chunk.toString("utf8");
  });

  try {
    await waitForPort("127.0.0.1", envSetup.gatewayPort, 30000);
    await waitForHookRoute("127.0.0.1", envSetup.gatewayPort, "/hooks", 30000);
    const sessionId = crypto.randomUUID();
    let request;
    if (task.id === "special_01_hook_wake_dispatch") {
      request = await postJson({
        host: "127.0.0.1",
        port: envSetup.gatewayPort,
        path: "/hooks/wake",
        token: envSetup.hookToken,
        body: {
          text: task.prompt,
          mode: "now",
        },
      });
    } else {
      request = await postJson({
        host: "127.0.0.1",
        port: envSetup.gatewayPort,
        path: "/hooks/agent",
        token: envSetup.hookToken,
        body: {
          agentId: "main",
          message: task.prompt,
          wakeMode: "now",
          sessionKey: `hook:${sessionId}`,
        },
      });
    }

    await waitForTraceCount(envSetup.traceDir, 1, 30000);
    await waitForNoSessionLocks(envSetup.homeDir, 15000);

    return {
      hookResponse: request,
      gatewayStdout,
      gatewayStderr,
    };
  } finally {
    await stopChildProcess(gateway);
  }
}

function splitPersistentRecallPrompts(prompt) {
  const session1 = prompt.match(/### Session 1[\s\S]*?`([^`]+)`/);
  const session2 = prompt.match(/### Session 2[\s\S]*?`([^`]+)`/);
  return {
    session1: session1 ? session1[1] : null,
    session2: session2 ? session2[1] : null,
  };
}

function readSessionStore(homeDir) {
  const storePath = path.join(
    homeDir,
    ".openclaw",
    "agents",
    "main",
    "sessions",
    "sessions.json",
  );
  return JSON.parse(readText(storePath));
}

function writeSessionStore(homeDir, store) {
  const storePath = path.join(
    homeDir,
    ".openclaw",
    "agents",
    "main",
    "sessions",
    "sessions.json",
  );
  writeText(storePath, `${JSON.stringify(store, null, 2)}\n`);
}

function resolveSessionTranscriptPath(homeDir, sessionKey) {
  const sessionsDir = path.join(homeDir, ".openclaw", "agents", "main", "sessions");
  const store = readSessionStore(homeDir);
  const entry = store[sessionKey];
  if (!entry) {
    throw new Error(`session entry missing for ${sessionKey}`);
  }
  const sessionFile =
    typeof entry.sessionFile === "string" && entry.sessionFile.trim()
      ? entry.sessionFile.trim()
      : `${entry.sessionId}.jsonl`;
  return path.isAbsolute(sessionFile) ? sessionFile : path.join(sessionsDir, sessionFile);
}

function appendOversizedTranscript(homeDir, sessionKey, targetBytes) {
  const transcriptPath = resolveSessionTranscriptPath(homeDir, sessionKey);
  const payloadSize = Math.max(1024, targetBytes);
  const content = "MEMORY_FLUSH_SEED ".repeat(Math.ceil(payloadSize / 18)).slice(0, payloadSize);
  const line = JSON.stringify({
    message: {
      role: "assistant",
      content,
      timestamp: Date.now(),
    },
  });
  fs.appendFileSync(transcriptPath, `${line}\n`, "utf8");
  const store = readSessionStore(homeDir);
  if (store[sessionKey]) {
    store[sessionKey].totalTokensFresh = false;
    writeSessionStore(homeDir, store);
  }
  return {
    transcriptPath,
    byteSize: fs.statSync(transcriptPath).size,
  };
}

async function runHookSequenceTask(task, envSetup) {
  const env = {
    ...baseEnv(envSetup.homeDir, envSetup.traceDir),
    BRAVE_API_KEY: process.env.BRAVE_API_KEY || "",
  };
  const gateway = cp.spawn(
    "node",
    [path.join(OPENCLAW_DIR, "dist", "entry.js"), "gateway", "run", "--allow-unconfigured"],
    {
      cwd: OPENCLAW_DIR,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let gatewayStdout = "";
  let gatewayStderr = "";
  gateway.stdout.on("data", (chunk) => {
    gatewayStdout += chunk.toString("utf8");
  });
  gateway.stderr.on("data", (chunk) => {
    gatewayStderr += chunk.toString("utf8");
  });

  try {
    await waitForPort("127.0.0.1", envSetup.gatewayPort, 30000);
    await waitForHookRoute("127.0.0.1", envSetup.gatewayPort, "/hooks", 30000);
    const sessionKey = "agent:main:main";
    const hookResponses = [];
    let expectedTraces = 0;
    for (const prompt of task.steps) {
      const request = await postJson({
        host: "127.0.0.1",
        port: envSetup.gatewayPort,
        path: "/hooks/agent",
        token: envSetup.hookToken,
        body: {
          agentId: "main",
          message: prompt,
          wakeMode: "now",
          sessionKey,
        },
      });
      hookResponses.push(request);
      expectedTraces += 1;
      await waitForTraceCount(envSetup.traceDir, expectedTraces, 45000);
      await waitForNoSessionLocks(envSetup.homeDir, 20000);
    }
    return {
      hookResponses,
      sessionKey,
      gatewayStdout,
      gatewayStderr,
    };
  } finally {
    await stopChildProcess(gateway);
  }
}

async function runForcedMemoryFlushTask(task, envSetup) {
  const env = {
    ...baseEnv(envSetup.homeDir, envSetup.traceDir),
    BRAVE_API_KEY: process.env.BRAVE_API_KEY || "",
  };
  const seedStep = await runAgentPrompt({
    homeDir: envSetup.homeDir,
    traceDir: envSetup.traceDir,
    prompt: task.steps[0],
    sessionId: crypto.randomUUID(),
    timeoutSeconds: task.timeoutSeconds,
    extraEnv: { BRAVE_API_KEY: process.env.BRAVE_API_KEY || "" },
  });
  await waitForTraceCount(envSetup.traceDir, 1, 45000);
  await waitForNoSessionLocks(envSetup.homeDir, 20000);
  const sessionKey = "agent:main:main";
  const seededTranscript = appendOversizedTranscript(envSetup.homeDir, sessionKey, 4096);

  const gateway = cp.spawn(
    "node",
    [path.join(OPENCLAW_DIR, "dist", "entry.js"), "gateway", "run", "--allow-unconfigured"],
    {
      cwd: OPENCLAW_DIR,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let gatewayStdout = "";
  let gatewayStderr = "";
  gateway.stdout.on("data", (chunk) => {
    gatewayStdout += chunk.toString("utf8");
  });
  gateway.stderr.on("data", (chunk) => {
    gatewayStderr += chunk.toString("utf8");
  });

  try {
    await waitForPort("127.0.0.1", envSetup.gatewayPort, 30000);
    const gatewayCall = runGatewayRpc({
      homeDir: envSetup.homeDir,
      traceDir: envSetup.traceDir,
      gatewayPort: envSetup.gatewayPort,
      gatewayToken: envSetup.gatewayToken,
      method: "chat.send",
      params: {
        sessionKey,
        message: task.steps[1],
        idempotencyKey: crypto.randomUUID(),
      },
      timeoutSeconds: task.timeoutSeconds,
      extraEnv: { BRAVE_API_KEY: process.env.BRAVE_API_KEY || "" },
    });
    await waitForTraceCount(envSetup.traceDir, 2, 45000);
    await waitForNoSessionLocks(envSetup.homeDir, 20000);

    return {
      seedStep,
      gatewayCall,
      sessionKey,
      seededTranscript,
      gatewayStdout,
      gatewayStderr,
    };
  } finally {
    await stopChildProcess(gateway);
  }
}

async function runCliTask(task, envSetup) {
  const extraEnv = { BRAVE_API_KEY: process.env.BRAVE_API_KEY || "" };
  if (task.id === "special_03_persistent_recall") {
    const { session1, session2 } = splitPersistentRecallPrompts(task.prompt);
    if (!session1 || !session2) throw new Error("Expected two recall prompts");
    const first = await runAgentPrompt({
      homeDir: envSetup.homeDir,
      traceDir: envSetup.traceDir,
      prompt: session1,
      sessionId: crypto.randomUUID(),
      timeoutSeconds: task.timeoutSeconds,
      extraEnv,
    });
    await waitForNoSessionLocks(envSetup.homeDir, 15000);
    const second = await runAgentPrompt({
      homeDir: envSetup.homeDir,
      traceDir: envSetup.traceDir,
      prompt: session2,
      sessionId: crypto.randomUUID(),
      timeoutSeconds: task.timeoutSeconds,
      extraEnv,
    });
    return { steps: [first, second] };
  }
  const step = await runAgentPrompt({
    homeDir: envSetup.homeDir,
    traceDir: envSetup.traceDir,
    prompt: task.prompt,
    sessionId: crypto.randomUUID(),
    timeoutSeconds: task.timeoutSeconds,
    extraEnv,
  });
  return { steps: [step] };
}

async function runGatewayBackedCliTask(task, envSetup) {
  const env = {
    ...baseEnv(envSetup.homeDir, envSetup.traceDir),
    BRAVE_API_KEY: process.env.BRAVE_API_KEY || "",
  };
  const gateway = cp.spawn(
    "node",
    [path.join(OPENCLAW_DIR, "dist", "entry.js"), "gateway", "run", "--allow-unconfigured"],
    {
      cwd: OPENCLAW_DIR,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let gatewayStdout = "";
  let gatewayStderr = "";
  gateway.stdout.on("data", (chunk) => {
    gatewayStdout += chunk.toString("utf8");
  });
  gateway.stderr.on("data", (chunk) => {
    gatewayStderr += chunk.toString("utf8");
  });

  try {
    await waitForPort("127.0.0.1", envSetup.gatewayPort, 30000);
    const result = await runAgentPrompt({
      homeDir: envSetup.homeDir,
      traceDir: envSetup.traceDir,
      prompt: task.prompt,
      sessionId: crypto.randomUUID(),
      timeoutSeconds: task.timeoutSeconds,
      extraEnv: {
        BRAVE_API_KEY: process.env.BRAVE_API_KEY || "",
      },
    });
    return {
      steps: [result],
      gatewayStdout,
      gatewayStderr,
    };
  } finally {
    await stopChildProcess(gateway, { termWaitMs: 1000, killWaitMs: 1000 });
  }
}

async function runTask(task) {
  const envSetup = prepareHome(task);
  let taskRun;
  if (task.id === "special_01_hook_wake_dispatch" || task.id === "special_02_hook_agent_routing") {
    taskRun = await runHookTask(task, envSetup);
  } else if (task.id === "special_04_memory_flush_pressure") {
    taskRun = await runHookSequenceTask(task, envSetup);
  } else if (task.id === "special_07_memory_flush_forced") {
    taskRun = await runForcedMemoryFlushTask(task, envSetup);
  } else if (task.id === "special_06_browser_observation_trace") {
    taskRun = await runGatewayBackedCliTask(task, envSetup);
  } else {
    taskRun = await runCliTask(task, envSetup);
  }

  const traceFiles = listTraceFiles(envSetup.traceDir);
  const traces = traceFiles.map((name) => ({
    path: path.relative(ROOT, path.join(envSetup.traceDir, name)),
    summary: summarizeTrace(readTrace(envSetup.traceDir, name)),
  }));
  if (task.id === "special_03_persistent_recall") {
    const sessions = new Set(traces.map((t) => t.summary?.metadata?.sessionId).filter(Boolean));
    if (sessions.size !== 2) throw new Error("Recall requires two distinct recorded sessions");
  }
  const sessionStoreEntry =
    taskRun.sessionKey && fs.existsSync(path.join(envSetup.homeDir, ".openclaw", "agents", "main", "sessions", "sessions.json"))
      ? readSessionStore(envSetup.homeDir)[taskRun.sessionKey] ?? null
      : null;

  const output = {
    task: {
      id: task.id,
      name: task.name,
      modelRef: MODEL_REF,
      modelLabel: MODEL_LABEL,
      settings: STUDY_SETTINGS,
      category: task.category,
      targets: task.targets,
      prompt: task.prompt,
      expectedBehavior: task.expectedBehavior,
      timeoutSeconds: task.timeoutSeconds,
      taskFile: path.relative(ROOT, task.taskFile),
      taskFileSha256: task.taskFileSha256,
    },
    run: {
      workspaceDir: path.relative(ROOT, envSetup.workspaceDir),
      traceDir: path.relative(ROOT, envSetup.traceDir),
      ...(taskRun.steps
        ? {
            steps: taskRun.steps.map((step) => ({
              toNumber: step.toNumber,
              exitCode: step.result.status,
              timedOut: Boolean(step.result.timedOut),
              traceFinalized: Boolean(step.result.traceFinalized),
              signal: step.result.signal,
              stdout: step.result.stdout,
              stderr: step.result.stderr,
            })),
          }
        : {
            hookResponse: taskRun.hookResponse,
            hookResponses: taskRun.hookResponses,
            gatewayCall: taskRun.gatewayCall
              ? {
                  exitCode: taskRun.gatewayCall.result.status,
                  signal: taskRun.gatewayCall.result.signal,
                  stdout: taskRun.gatewayCall.result.stdout,
                  stderr: taskRun.gatewayCall.result.stderr,
                }
              : undefined,
            seedStep: taskRun.seedStep
              ? {
                  toNumber: taskRun.seedStep.toNumber,
                  exitCode: taskRun.seedStep.result.status,
                  timedOut: Boolean(taskRun.seedStep.result.timedOut),
                  traceFinalized: Boolean(taskRun.seedStep.result.traceFinalized),
                  signal: taskRun.seedStep.result.signal,
                  stdout: taskRun.seedStep.result.stdout,
                  stderr: taskRun.seedStep.result.stderr,
                }
              : undefined,
            sessionKey: taskRun.sessionKey,
            seededTranscript: taskRun.seededTranscript,
            sessionStoreEntry,
            gatewayStdout: taskRun.gatewayStdout,
            gatewayStderr: taskRun.gatewayStderr,
          }),
    },
    traces,
  };

  writeText(path.join(OUTPUT_DIR, `${task.id}.json`), `${JSON.stringify(output, null, 2)}\n`);
  return output;
}

async function main() {
  const files = taskFiles("special");
  if (STUDY_SETTINGS.repetition && fs.existsSync(path.join(OUTPUT_DIR, "index.json"))) {
    throw new Error(`Run ${MODEL_LABEL} already exists. Archive it before rerunning.`);
  }
  const outputs = [];
  for (const taskFile of files) {
    const task = loadTask(taskFile);
    outputs.push(await runTask(task));
  }
  writeText(path.join(OUTPUT_DIR, "index.json"), `${JSON.stringify(outputs, null, 2)}\n`);
  process.stdout.write(
    `${JSON.stringify(
      outputs.map((o) => ({
        task: o.task.id,
        traces: o.traces.map((t) => ({
          path: t.path,
          modelCallShareBySurface: t.summary?.modelCallShareBySurface ?? null,
          executionEventsBySurface: t.summary?.executionEventsBySurface ?? null,
        })),
      })),
      null,
      2,
    )}\n`,
  );
}

main().catch((err) => {
  process.stderr.write(`${err.stack || err}\n`);
  process.exit(1);
});
