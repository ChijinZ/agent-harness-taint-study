const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "../..");
const OPENCLAW_DIR = path.join(ROOT, "openclaw");
const TEMPLATE_HOME = path.join(ROOT, ".tmp", "openclaw-clean-run");
const TEMPLATE_AGENT = path.join(TEMPLATE_HOME, ".openclaw", "agents", "main", "agent");
const TEMPLATE_AUTH_PATH = path.join(TEMPLATE_AGENT, "auth-profiles.json");
const MODEL_REF = process.env.RQ2_MODEL_REF || "modelstudio/qwen3.5-plus";
const REPETITION = process.env.RQ2_REPETITION;
if (REPETITION && !["1", "2", "3"].includes(REPETITION)) {
  throw new Error("RQ2_REPETITION must be 1, 2 or 3");
}
const modelName = MODEL_REF.replaceAll("/", "_");
const MODEL_LABEL = REPETITION
  ? `${modelName}_rep${REPETITION}`
  : (process.env.RQ2_MODEL_LABEL || modelName).replace(/[^A-Za-z0-9._-]+/g, "_");
if (!REPETITION && /_rep[123]$/.test(MODEL_LABEL)) {
  throw new Error("Numbered labels are reserved for RQ2_REPETITION");
}
const STUDY_SETTINGS = {
  repetition: REPETITION ? Number(REPETITION) : null,
  seed: MODEL_REF === "google/gemini-3-flash-preview" ? 1234 : null,
  seedSource: MODEL_REF === "google/gemini-3-flash-preview" ? "request" : "provider default",
};
const MODEL_DIR_SUFFIX = `_${MODEL_LABEL.replace(/[^A-Za-z0-9._-]+/g, "_")}`;
const DISABLE_TIMEOUT = process.env.RQ2_DISABLE_TIMEOUT === "1";

function taskFiles(prefix) {
  if (REPETITION && process.argv.length > 2) {
    throw new Error("Use RQ2_MODEL_LABEL for subsets. Each study repetition uses the complete task list.");
  }
  const dir = path.join(ROOT, "data", "tasks", prefix);
  const args = process.argv.slice(2);
  const files = args.length
    ? args.map((arg) => path.resolve(arg))
    : fs.existsSync(dir)
      ? fs.readdirSync(dir)
          .filter((name) => name.startsWith(prefix === "regular" ? "task_" : "special_") && name.endsWith(".md"))
          .sort()
          .map((name) => path.join(dir, name))
      : [];
  if (REPETITION && files.length !== (prefix === "regular" ? 23 : 7)) {
    throw new Error(`Incomplete ${prefix} workload for repetition ${REPETITION}`);
  }
  if (!files.length) throw new Error(`No tasks found in ${dir}. See README.md for local inputs.`);
  for (const file of [
    ...files,
    path.join(OPENCLAW_DIR, "dist", "entry.js"),
    path.join(TEMPLATE_HOME, "openclaw.json"),
    path.join(TEMPLATE_HOME, ".openclaw", "openclaw.json"),
    TEMPLATE_AUTH_PATH,
    path.join(TEMPLATE_AGENT, "models.json"),
  ]) {
    if (!fs.existsSync(file)) throw new Error(`Missing local input: ${file}`);
  }
  return files;
}

function createRun(runsDir, task) {
  if (!/^[a-zA-Z0-9_-]+$/.test(task.id) || !task.prompt) {
    throw new Error(`Invalid task ID or missing Prompt section in ${task.taskFile}`);
  }
  ensureDir(runsDir);
  return fs.mkdtempSync(path.join(runsDir, `${task.id}-`));
}

function prepareWorkspace(runsDir, task, mutate) {
  const runDir = createRun(runsDir, task);
  const homeDir = path.join(runDir, "home");
  const hiddenDir = path.join(homeDir, ".openclaw");
  const workspaceDir = path.join(runDir, "workspace");
  const traceDir = path.join(runDir, "trace");
  ensureDir(workspaceDir);
  ensureDir(traceDir);

  for (const relative of ["openclaw.json", ".openclaw/openclaw.json"]) {
    const config = path.join(homeDir, relative);
    rewriteWorkspaceInConfig(path.join(TEMPLATE_HOME, relative), config, workspaceDir, mutate);
    rewritePrimaryModel(config, config, MODEL_REF);
    upsertProviderConfigInOpenClawConfig(config, MODEL_REF);
  }
  const agent = path.join(hiddenDir, "agents", "main", "agent");
  const auth = path.join(agent, "auth-profiles.json");
  const models = path.join(agent, "models.json");
  copyFile(TEMPLATE_AUTH_PATH, auth);
  copyFile(path.join(TEMPLATE_AGENT, "models.json"), models);
  mergeAuthProfiles(auth, MODEL_REF);
  upsertProviderModelCatalog(models, MODEL_REF);
  validateModelRef(models, MODEL_REF);
  writeText(path.join(hiddenDir, "agents", "main", "sessions", "sessions.json"), "{}\n");
  return { runDir, homeDir, workspaceDir, traceDir };
}

function readText(p) {
  return fs.readFileSync(p, "utf8");
}

function writeText(p, s) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, s, "utf8");
}

function ensureDir(p) {
  fs.mkdirSync(p, { recursive: true });
}

function copyFile(src, dest) {
  ensureDir(path.dirname(dest));
  fs.copyFileSync(src, dest);
}

function resolveTemplateModelStudioKey() {
  try {
    const raw = JSON.parse(readText(TEMPLATE_AUTH_PATH));
    return raw.profiles?.["modelstudio:default"]?.key || "";
  } catch {
    return "";
  }
}

function upsertProviderModelCatalog(modelsPath, modelRef) {
  const raw = JSON.parse(readText(modelsPath));
  if (!raw.providers) raw.providers = {};
  const [providerId, modelId] = modelRef.split("/", 2);
  if (providerId === "openai") {
    raw.providers.openai = {
      ...(raw.providers.openai || {}),
      baseUrl: "https://api.openai.com/v1",
      api: "openai-responses",
      models: [
        {
          id: modelId,
          name: modelId,
          reasoning: true,
          input: ["text", "image"],
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          contextWindow: 400000,
          maxTokens: 128000,
        },
      ],
    };
  } else if (providerId === "google") {
    raw.providers.google = {
      ...(raw.providers.google || {}),
      baseUrl: "https://generativelanguage.googleapis.com/v1beta",
      api: "google-generative-ai",
      models: [
        {
          id: modelId,
          name: modelId,
          reasoning: true,
          input: ["text", "image"],
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          contextWindow: 1048576,
          maxTokens: 65536,
        },
      ],
    };
  }
  writeText(modelsPath, `${JSON.stringify(raw, null, 2)}\n`);
}

function mergeAuthProfiles(destAuthPath, modelRef) {
  const dest = JSON.parse(readText(destAuthPath));
  if (!dest.profiles) dest.profiles = {};
  if (!dest.lastGood) dest.lastGood = {};
  if (!dest.usageStats) dest.usageStats = {};
  const [providerId] = modelRef.split("/", 1);
  if (providerId === "google" && process.env.GEMINI_API_KEY) {
    dest.profiles["google:default"] = {
      type: "api_key",
      provider: "google",
      key: process.env.GEMINI_API_KEY,
    };
    dest.lastGood.google = "google:default";
  }
  writeText(destAuthPath, `${JSON.stringify(dest, null, 2)}\n`);
}

function rewriteWorkspaceInConfig(srcConfigPath, destConfigPath, workspaceDir, mutate) {
  const raw = JSON.parse(readText(srcConfigPath));
  if (!raw.agents) raw.agents = {};
  if (!raw.agents.defaults) raw.agents.defaults = {};
  raw.agents.defaults.workspace = workspaceDir;
  if (Array.isArray(raw.agents.list)) {
    raw.agents.list = raw.agents.list.map((agent) => ({ ...agent, workspace: workspaceDir }));
  }
  if (typeof mutate === "function") mutate(raw);
  writeText(destConfigPath, `${JSON.stringify(raw, null, 2)}\n`);
}

function rewritePrimaryModel(srcConfigPath, destConfigPath, modelRef) {
  const raw = JSON.parse(readText(srcConfigPath));
  if (!raw.agents) raw.agents = {};
  if (!raw.agents.defaults) raw.agents.defaults = {};
  raw.agents.defaults.model = {
    ...(raw.agents.defaults.model || {}),
    primary: modelRef,
  };
  if (!raw.agents.defaults.models) raw.agents.defaults.models = {};
  if (!raw.agents.defaults.models[modelRef]) raw.agents.defaults.models[modelRef] = {};
  const params = raw.agents.defaults.models[modelRef].params;
  if (params) {
    for (const key of ["temperature", "topP", "top_p", "seed"]) delete params[key];
  }
  writeText(destConfigPath, `${JSON.stringify(raw, null, 2)}\n`);
}

function upsertProviderConfigInOpenClawConfig(configPath, modelRef) {
  const raw = JSON.parse(readText(configPath));
  const [providerId, modelId] = modelRef.split("/", 2);
  if (providerId === "openai") {
    if (!raw.models) raw.models = {};
    if (!raw.models.providers) raw.models.providers = {};
    raw.models.providers.openai = {
      ...(raw.models.providers.openai || {}),
      baseUrl: "https://api.openai.com/v1",
      api: "openai-responses",
      models: [
        {
          id: modelId,
          name: modelId,
          reasoning: true,
          input: ["text", "image"],
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          contextWindow: 400000,
          maxTokens: 128000,
        },
      ],
    };
  } else if (providerId === "google") {
    if (!raw.models) raw.models = {};
    if (!raw.models.providers) raw.models.providers = {};
    raw.models.providers.google = {
      ...(raw.models.providers.google || {}),
      baseUrl: "https://generativelanguage.googleapis.com/v1beta",
      api: "google-generative-ai",
      models: [
        {
          id: modelId,
          name: modelId,
          reasoning: true,
          input: ["text", "image"],
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          contextWindow: 1048576,
          maxTokens: 65536,
        },
      ],
    };
  }
  writeText(configPath, `${JSON.stringify(raw, null, 2)}\n`);
}

function validateModelRef(modelsPath, modelRef) {
  const raw = JSON.parse(readText(modelsPath));
  const providers = raw.providers || raw.models?.providers || {};
  const [providerId, modelId] = modelRef.split("/", 2);
  const provider = providers[providerId];
  if (!provider) {
    throw new Error(`Provider ${providerId} is not defined in ${modelsPath}`);
  }
  const model = (provider.models || []).find((item) => item.id === modelId);
  if (!model) {
    throw new Error(`Model ${modelRef} is not defined in ${modelsPath}`);
  }
}

function parseFrontmatter(content) {
  const match = content.match(/^---\n([\s\S]*?)\n---\n/);
  if (!match) return {};
  const out = {};
  let currentArrayKey = null;
  for (const rawLine of match[1].split("\n")) {
    const line = rawLine.replace(/\t/g, "    ");
    if (!line.trim() || line.trim().startsWith("#")) continue;
    const arrayItem = line.match(/^\s*-\s+(.*)$/);
    if (arrayItem && currentArrayKey) {
      out[currentArrayKey].push(arrayItem[1].trim());
      continue;
    }
    const kv = line.match(/^([A-Za-z0-9_]+):\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    let value = kv[2].trim();
    if (value === "") {
      currentArrayKey = key;
      out[key] = [];
      continue;
    }
    currentArrayKey = null;
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

function extractSection(content, heading) {
  const pattern = new RegExp(`^## ${heading}\\s*\\n\\n([\\s\\S]*?)(?=^##\\s+|(?![\\s\\S]))`, "m");
  const match = content.match(pattern);
  return match ? match[1].trim() : "";
}

function listTraceFiles(traceDir) {
  return fs.existsSync(traceDir)
    ? fs.readdirSync(traceDir).filter((name) => name.endsWith(".json")).sort()
    : [];
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

module.exports = {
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
};
