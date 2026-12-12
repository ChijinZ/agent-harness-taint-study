#!/usr/bin/env node
/*
 * Function-level external-input taint analysis for OpenClaw.
 *
 * The analyzer uses ts-morph to collect functions and resolve calls.
 * It updates function summaries until they stabilize, then groups
 * the findings by input surface and module.
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { Worker, isMainThread, parentPort, workerData } = require("node:worker_threads");
const { Project, Node, SyntaxKind } = require("ts-morph");

const ROOT_DIR = path.resolve(__dirname, "..");
const OPENCLAW_DIR = path.join(ROOT_DIR, "openclaw");
const REPORT_PATH = path.join(ROOT_DIR, "outputs", "taint.md");
const JSON_PATH = path.join(ROOT_DIR, "data", "processed", "external_input_surfaces_taint.json");

// Group sinks by how the input affects the agent.
const SEMANTIC_SINK_GROUPS = [
  {
    id: "initial_task_input_sinks",
    description:
      "Program points where external data is incorporated into the initial model-visible input of an agent task or turn.",
    sinkIds: new Set(["system_prompt_assembly", "agent_context_assembly", "reply_generation"]),
  },
  {
    id: "reasoning_state_sinks",
    description:
      "Program points where external data enters the agent's ongoing reasoning state during execution, including direct observations and runtime context that is reinjected into later model calls.",
    sinkIds: new Set([
      "provider_response_handling",
      "tool_observation_bridge",
      "runtime_context_reinjection",
    ]),
  },
  {
    id: "execution_control_sinks",
    description:
      "Program points where external data changes agent execution control, including dispatch, routing, wake-up, and turn triggering.",
    sinkIds: new Set([
      "channel_reply_dispatch",
      "hook_dispatch_bridge",
      "cron_isolated_agent_turn",
      "acp_gateway_agent",
      "memory_flush_control",
    ]),
  },
];

const EXCLUDED_RE = /(\.test\.|\.spec\.|\.e2e\.|\/node_modules\/|\/dist\/|\/coverage\/|\/build\/)/;
const RELEVANT_FILE_RE =
  /^(src\/(gateway|acp|cli|commands|config|browser|media|media-understanding|link-understanding|hooks|cron|plugins|plugin-sdk|channels|line|providers|auto-reply|canvas-host|agents\/skills|agents\/pi-embedded-runner|agents\/tools|agents\/sandbox|node-host)\/|src\/(index|entry)\.ts$|src\/agents\/(apply-patch|pi-tools\.read|pi-embedded-error-observation|pi-embedded-subscribe(\.handlers\.messages)?|pi-embedded-subscribe)\.ts$|extensions\/|apps\/|skills\/)/;

const MODULE_MAPPING = {
  agents_core: ["src/agents", "src/context-engine"],
  gateway: ["src/gateway", "src/acp", "src/routing"],
  config: ["src/config", "src/types"],
  app_messaging: ["apps", "src/channels", "src/line", "src/whatsapp"],
  auto_reply: ["src/auto-reply"],
  cli_ui: ["src/cli", "src/commands", "src/wizard", "src/terminal", "src/tui", "ui"],
  infra: ["src/infra", "src/logging", "src/shared", "src/utils", "src/compat"],
  plugins: ["src/plugin-sdk", "src/plugins"],
  runtime: ["src/sessions", "src/memory", "src/cron", "src/daemon", "src/process", "src/node-host", "src/pairing"],
  tests: ["test", "test-fixtures", "src/test-helpers", "src/test-utils"],
  docs: ["docs", "changelog"],
  skills: ["skills", "src/agents/skills"],
  media: ["src/browser", "src/media", "src/media-understanding", "src/tts", "src/canvas-host", "src/link-understanding"],
  security: ["src/security", "src/secrets", "src/hooks"],
  providers: ["src/providers"],
  support: ["scripts", "assets", "git-hooks", "patches", "vendor", "src/i18n", "src/markdown", "packages", "Swabble"],
};

const EXTENSION_DIRS = [
  "extensions/telegram",
  "extensions/discord",
  "extensions/slack",
  "extensions/whatsapp",
  "extensions/signal",
  "extensions/feishu",
  "extensions/matrix",
  "extensions/msteams",
  "extensions/mattermost",
  "extensions/irc",
  "extensions/googlechat",
  "extensions/nostr",
  "extensions/zalo",
  "extensions/zalouser",
  "extensions/bluebubbles",
  "extensions/line",
  "extensions/imessage",
  "extensions/nextcloud-talk",
  "extensions/synology-chat",
  "extensions/tlon",
  "extensions/twitch",
];

const INPUT_SURFACE_TAXONOMY = [
  {
    id: "user_interaction_inputs",
    description:
      "User-authored messages, commands, and interaction payloads, together with platform-delivered context and metadata directly associated with those user interactions.",
  },
  {
    id: "network_control_inputs",
    description: "Network-reachable and control-plane inputs such as gateway HTTP/WS, ACP events, and other remote orchestration endpoints.",
  },
  {
    id: "external_content_inputs",
    description:
      "Externally sourced content that is fetched, parsed, observed, or transformed before being injected into agent context, including browser-backed web content and page state.",
  },
  {
    id: "configuration_inputs",
    description: "Configuration and environment inputs that shape agent policy, routing, model selection, and prompt behavior.",
  },
  {
    id: "extension_inputs",
    description: "Skills, plugins, and hook artifacts that extend prompt assembly or execution behavior.",
  },
  {
    id: "persistent_state_inputs",
    description: "Persisted conversation or system state that is reloaded and reused in later turns.",
  },
  {
    id: "automated_trigger_inputs",
    description: "Deferred or automated triggers such as cron jobs, hook-triggered isolated turns, watchers, and scheduled payloads.",
  },
  {
    id: "runtime_observation_inputs",
    description: "Tool outputs, subprocesses, file reads, browser actions, sandbox bridges, and other runtime observations that re-enter the agent loop.",
  },
];

const SOURCE_RULES = [
  {
    name: "user_interaction_inputs",
    description:
      "User-authored messages, commands, and interaction payloads, together with platform-delivered context and metadata directly associated with those user interactions.",
    filePatterns: [
      /^src\/index\.ts$/,
      /^src\/channel-web\.ts$/,
      /^src\/acp\/client\.ts$/,
      /^src\/commands\/agent\.ts$/,
      /^src\/line\//,
      /^src\/tui\//,
      /^src\/cli\//,
      /^src\/cli\/(acp-cli|memory-cli|route|run-main)\.ts$/,
      /^src\/cli\/program\/(message|register\.agent)(\/|\.|$)/,
      /^apps\/(android\/app|ios\/Sources|macos\/Sources)\//,
      /^apps\/shared\/OpenClawKit\/Sources\//,
      /^src\/channels\/transport\//,
      /^src\/channels\/web\//,
      /^extensions\/[^/]+\/src\/monitor.*\.ts$/,
      /^extensions\/[^/]+\/src\/.*monitor.*\.ts$/,
      /^extensions\/[^/]+\/src\/http\//,
      /^extensions\/[^/]+\/src\/actions\//,
      /^extensions\/[^/]+\/src\/voice\//,
      /^extensions\/[^/]+\/src\/monitor\/events\//,
      /^extensions\/[^/]+\/src\/monitor\/message-handler\//,
      /^extensions\/[^/]+\/src\/monitor-handler\//,
      /^extensions\/[^/]+\/src\/monitor\/.*(provider|rest-fetch|thread-bindings|presence|channel-config|room-context).*\.ts$/,
      /^extensions\/[^/]+\/src\/monitor\/.*(command|message|interaction|slash|inbound-context|reply-context|native-command|native-command-context).*\.ts$/,
      /^extensions\/[^/]+\/src\/bot\//,
      /^extensions\/[^/]+\/src\/bot.*\.ts$/,
      /^extensions\/[^/]+\/src\/.*interaction.*\.ts$/,
      /^extensions\/[^/]+\/src\/.*slash.*\.ts$/,
      /^extensions\/[^/]+\/src\/webhook.*\.ts$/,
      /^extensions\/[^/]+\/src\/.*webhook.*\.ts$/,
      /^extensions\/[^/]+\/src\/channel.*\.ts$/,
      /^extensions\/[^/]+\/src\/.*channel.*\.ts$/,
      /^extensions\/[^/]+\/src\/inbound\//,
      /^extensions\/[^/]+\/src\/inbound.*\.ts$/,
      /^extensions\/[^/]+\/src\/.*inbound.*\.ts$/,
    ],
    textPatterns: [
      /process\.argv/,
      /process\.stdin/,
      /program\.parseAsync/,
      /for await \(const chunk of process\.stdin\)/,
      /message/i,
      /interaction/i,
      /slash/i,
      /app_mention/i,
      /ctxPayload/i,
    ],
    parameterNames: ["req", "request", "argv", "input", "line", "message", "event", "interaction", "payload", "body", "ctx"],
    sourceExprPatterns: [/process\.argv/, /process\.stdin/, /\.message/, /\.text/, /\.payload/, /\.interaction/, /\.body/],
  },
  {
    name: "network_control_inputs",
    description: "Gateway HTTP/WS and other remote control-plane ingress.",
    filePatterns: [/^src\/gateway\//, /^src\/acp\//, /^src\/canvas-host\//],
    textPatterns: [/app\.post\(/, /app\.get\(/, /createServer\(/, /WebSocket/, /readJsonBody\(/, /authorizeHttpGatewayConnect/],
    parameterNames: ["req", "request", "evt", "event", "msg", "message"],
    sourceExprPatterns: [/readJsonBody\(/, /\.headers/, /\.url/, /\.body/, /\.query/, /WebSocket/, /evt/, /event/],
  },
  {
    name: "external_content_inputs",
    description: "Browser-backed web content, attachments, remote content fetches, media parses, and document ingestion.",
    filePatterns: [/^src\/media\//, /^src\/media-understanding\//, /^src\/browser\//, /^src\/link-understanding\//],
    textPatterns: [
      /fetch\(/,
      /fetchBrowserJson/,
      /runLinkUnderstanding\(/,
      /applyLinkUnderstanding/,
      /applyMediaUnderstanding/,
      /input-files/,
      /parse\(/,
      /pdf/i,
      /audio/i,
      /image/i,
      /base64/i,
      /\/act/,
      /\/snapshot/,
      /\/navigate/,
      /\/console/,
      /\/errors/,
      /\/requests/,
      /\/response\/body/,
      /page\./,
      /req\./,
    ],
    parameterNames: ["input", "url", "file", "content", "body", "payload", "req", "request", "page", "ctx", "baseUrl"],
    sourceExprPatterns: [
      /fetch\(/,
      /fetchBrowserJson/,
      /runLinkUnderstanding\(/,
      /readFile/,
      /base64/i,
      /pdf/i,
      /audio/i,
      /image/i,
      /readJsonBody\(/,
      /\.body/,
      /\.url/,
      /\.query/,
      /req\./,
      /page\./,
    ],
  },
  {
    name: "configuration_inputs",
    description: "Environment variables, .env files, config files, include files, and session/config persistence.",
    filePatterns: [
      /^src\/config\//,
      /^src\/entry\.ts$/,
      /^src\/agents\/pi-embedded-runner\/run\/attempt\.ts$/,
      /^src\/agents\/cli-runner\/helpers\.ts$/,
      /^src\/auto-reply\/reply\/dispatch-from-config\.ts$/,
      /^src\/gateway\/server\/hooks\.ts$/,
    ],
    textPatterns: [
      /process\.env/,
      /loadDotEnv\(/,
      /readFileSync\(/,
      /JSON5/,
      /resolveConfigIncludes/,
      /loadConfig\(/,
      /params\.config/,
      /params\.cfg/,
      /cfg:/,
      /buildEmbeddedSystemPrompt\(/,
      /buildAgentSystemPrompt\(/,
      /dispatchReplyFromConfig\(/,
      /runCronIsolatedAgentTurn\(/,
    ],
    parameterNames: ["env", "config", "cfg", "raw", "snapshot"],
    sourceExprPatterns: [
      /process\.env/,
      /loadDotEnv\(/,
      /readFileSync\(/,
      /JSON5/,
      /loadConfig\(/,
      /params\.config/,
      /params\.cfg/,
      /cfg:/,
    ],
  },
  {
    name: "extension_inputs",
    description: "SKILL.md artifacts and skill prompt snapshots loaded from the filesystem and injected into the agent system prompt.",
    filePatterns: [/^src\/agents\/skills\//, /^src\/auto-reply\/reply\/session-updates\.ts$/],
    textPatterns: [
      /loadSkillsFromDir/,
      /formatSkillsForPrompt/,
      /buildWorkspaceSkillSnapshot/,
      /resolveSkillsPromptForRun/,
      /readFileSync\(skill\.filePath/,
      /skillsSnapshot/,
    ],
    parameterNames: ["workspaceDir", "entries", "skillsSnapshot", "config", "cfg"],
    sourceExprPatterns: [/readFileSync\(skill\.filePath/, /loadSkillsFromDir/, /buildWorkspaceSkillSnapshot/, /skillsSnapshot/],
  },
  {
    name: "automated_trigger_inputs",
    description: "Hooks, webhooks, Gmail watchers, cron jobs, and delayed execution payloads.",
    filePatterns: [/^src\/hooks\//, /^src\/cron\//, /^src\/gateway\/server\/hooks\.ts$/],
    textPatterns: [/hook/i, /cron/i, /schedule/i, /requestHeartbeatNow/, /runCronIsolatedAgentTurn/],
    parameterNames: ["payload", "job", "body", "req", "request", "event"],
    sourceExprPatterns: [/readJsonBody\(/, /\.payload/, /\.message/, /\.body/, /requestHeartbeatNow/, /runCronIsolatedAgentTurn/],
  },
  {
    name: "extension_inputs",
    description: "Plugins, skills, and hook artifacts that add externally supplied behavior and routes.",
    filePatterns: [/^src\/plugins\//, /^extensions\//, /^skills\//],
    textPatterns: [/registerChannel\(/, /plugin/i, /skills/i, /HOOK\.md/, /loadConfig\(/],
    parameterNames: ["plugin", "payload", "config", "cfg", "entry"],
    sourceExprPatterns: [/registerChannel\(/, /plugin/i, /skills/i, /loadConfig\(/],
  },
  {
    name: "persistent_state_inputs",
    description: "Session stores, skill snapshots, memory-like state, and persisted system events that are reloaded into later turns.",
    filePatterns: [
      /^src\/config\/sessions\//,
      /^src\/memory\//,
      /^src\/auto-reply\/reply\/session-updates\.ts$/,
      /^src\/auto-reply\/reply\/get-reply-run\.ts$/,
      /^src\/auto-reply\/reply\/agent-runner\.ts$/,
      /^src\/auto-reply\/reply\/agent-runner-memory\.ts$/,
      /^src\/auto-reply\/reply\/memory-flush\.ts$/,
      /^src\/infra\/system-events\.ts$/,
    ],
    textPatterns: [
      /sessionStore/i,
      /sessionEntry/,
      /skillsSnapshot/,
      /updateSessionStore\(/,
      /drainSystemEventEntries\(/,
      /ensureSkillSnapshot\(/,
      /drainFormattedSystemEvents\(/,
      /runMemoryFlushIfNeeded\(/,
      /shouldRunMemoryFlush\(/,
      /readSessionLogSnapshot\(/,
      /readLastNonzeroUsageFromSessionLog\(/,
      /resolveSessionFilePath\(/,
      /memoryFlushCompactionCount/,
      /totalTokens/,
      /transcriptPath/,
      /readFileSync\(/,
      /readFile\(/,
    ],
    parameterNames: ["sessionEntry", "sessionStore", "storePath", "sessionKey", "skillsSnapshot", "sessionId", "entry"],
    sourceExprPatterns: [
      /skillsSnapshot/,
      /sessionStore/i,
      /sessionEntry/,
      /ensureSkillSnapshot\(/,
      /drainFormattedSystemEvents\(/,
      /runMemoryFlushIfNeeded\(/,
      /shouldRunMemoryFlush\(/,
      /drainSystemEventEntries\(/,
      /readSessionLogSnapshot\(/,
      /readLastNonzeroUsageFromSessionLog\(/,
      /resolveSessionFilePath\(/,
      /memoryFlushCompactionCount/,
      /totalTokens/,
      /transcriptPath/,
      /readFileSync\(/,
      /readFile\(/,
    ],
  },
  {
    name: "runtime_observation_inputs",
    description: "Tool returns, subprocess output, browser action results, sandbox bridge data, and file-read observations produced during agent execution.",
    filePatterns: [
      /^src\/agents\/tools\//,
      /^src\/agents\/sandbox\//,
      /^src\/node-host\//,
      /^src\/agents\/apply-patch\.ts$/,
      /^src\/agents\/pi-tools\.read\.ts$/,
    ],
    textPatterns: [/stdout/i, /stderr/i, /spawn\(/, /exec\(/, /readFile\(/, /tool result/i, /tool output/i, /sandbox/i, /browser result/i],
    parameterNames: ["stdout", "stderr", "result", "output", "buffer", "content", "sandbox"],
    sourceExprPatterns: [/stdout/i, /stderr/i, /spawn\(/, /exec\(/, /readFile\(/, /tool result/i, /tool output/i, /browser result/i],
  },
];

const SINK_RULES = [
  {
    id: "system_prompt_assembly",
    calleeNames: new Set([
      "buildEmbeddedSystemPrompt",
      "buildAgentSystemPrompt",
      "resolveSkillsPromptForRun",
      "buildInboundMetaSystemPrompt",
    ]),
    filePatterns: [
      /src\/agents\/pi-embedded-runner\/system-prompt\.ts$/,
      /src\/agents\/system-prompt\.ts$/,
      /src\/agents\/skills\/workspace\.ts$/,
      /src\/auto-reply\/reply\/inbound-meta\.ts$/,
    ],
    description: "System prompt assembly path where skill and configuration artifacts are injected into the final agent prompt.",
  },
  {
    id: "agent_context_assembly",
    calleeNames: new Set([
      "applyMediaUnderstanding",
      "applyLinkUnderstanding",
      "drainFormattedSystemEvents",
      "finalizeInboundContext",
    ]),
    filePatterns: [
      /src\/media-understanding\/apply\.ts$/,
      /src\/link-understanding\/apply\.ts$/,
      /src\/auto-reply\/reply\/session-updates\.ts$/,
      /src\/auto-reply\/reply\/inbound-context\.ts$/,
    ],
    description: "Task-entry context materialization path where external content or persisted context is concretely assembled into the agent-visible input for the current turn.",
  },
  {
    id: "channel_reply_dispatch",
    calleeNames: new Set([
      "dispatchReplyFromConfig",
      "dispatchInboundMessage",
      "dispatchInboundMessageWithBufferedDispatcher",
      "dispatchInboundMessageWithDispatcher",
      "dispatchReplyWithBufferedBlockDispatcher",
      "dispatchReplyWithDispatcher",
    ]),
    filePatterns: [
      /src\/auto-reply\/reply\/dispatch-from-config\.ts$/,
      /src\/auto-reply\/dispatch\.ts$/,
      /src\/auto-reply\/reply\/provider-dispatcher\.ts$/,
    ],
    description: "Messaging and channel handoff path into the auto-reply agent pipeline.",
  },
  {
    id: "reply_generation",
    calleeNames: new Set(["getReplyFromConfig", "runPreparedReply"]),
    filePatterns: [
      /src\/auto-reply\/reply\/get-reply\.ts$/,
      /src\/auto-reply\/dispatch\.ts$/,
      /src\/auto-reply\/reply\/dispatch-from-config\.ts$/,
      /src\/auto-reply\/reply\/get-reply-run\.ts$/,
    ],
    description: "Primary reply-generation boundary where task-entry model input has been fully assembled and is about to be consumed by the agent run.",
  },
  {
    id: "cron_isolated_agent_turn",
    calleeNames: new Set(["runCronIsolatedAgentTurn"]),
    filePatterns: [/src\/cron\/isolated-agent\.ts$/, /src\/gateway\/server\/hooks\.ts$/],
    description: "Deferred agent execution path for hooks and cron jobs.",
  },
  {
    id: "hook_dispatch_bridge",
    calleeNames: new Set(["dispatchAgentHook", "dispatchWakeHook"]),
    filePatterns: [/src\/gateway\/server-http\.ts$/, /src\/gateway\/server\/hooks\.ts$/],
    description: "Gateway handoff path from HTTP/webhook ingress into agent/system actions.",
  },
  {
    id: "acp_gateway_agent",
    calleeNames: new Set(["AcpGatewayAgent", "handleGatewayEvent"]),
    filePatterns: [/src\/acp\/translator\.ts$/, /src\/acp\/server\.ts$/],
    description: "ACP control-plane path into gateway-backed agent handling.",
  },
  {
    id: "provider_response_handling",
    calleeNames: new Set(["recordAssistantUsage", "handleMessageStart", "handleTextDelta", "handleTextEnd"]),
    filePatterns: [
      /src\/agents\/pi-embedded-subscribe\.ts$/,
      /src\/agents\/pi-embedded-subscribe\.handlers\.messages\.ts$/,
      /src\/agents\/pi-embedded-error-observation\.ts$/,
    ],
    description: "Provider response handling path where model-originated signals are turned into agent-visible state or observations.",
  },
  {
    id: "tool_observation_bridge",
    calleeNames: new Set([
      "invokeNodeHost",
      "invokeSystemRun",
      "readFile",
      "callBrowserTool",
      "applyPatch",
      "browserConsoleMessages",
      "browserPageErrors",
      "browserRequests",
      "browserResponseBody",
      "browserTraceStart",
      "browserTraceStop",
      "browserHighlight",
      "fetchBrowserJson",
    ]),
    filePatterns: [
      /src\/node-host\/invoke\.ts$/,
      /src\/node-host\/invoke-system-run\.ts$/,
      /src\/agents\/pi-tools\.read\.ts$/,
      /src\/agents\/apply-patch\.ts$/,
      /src\/agents\/tools\/browser-tool\.ts$/,
      /src\/browser\/client-actions-observe\.ts$/,
      /src\/browser\/client-fetch\.ts$/,
      /src\/browser\/pw-tools-core\.responses\.ts$/,
      /src\/browser\/pw-tools-core\.snapshot\.ts$/,
      /src\/browser\/routes\/agent\.snapshot\.ts$/,
      /src\/browser\/routes\/agent\.storage\.ts$/,
    ],
    description: "Tool and execution-environment result path where external observations are returned back into the agent loop.",
  },
  {
    id: "runtime_context_reinjection",
    calleeNames: new Set([
      "drainFormattedSystemEvents",
      "ensureSkillSnapshot",
      "readPostCompactionContext",
    ]),
    filePatterns: [
      /src\/auto-reply\/reply\/session-updates\.ts$/,
      /src\/auto-reply\/reply\/post-compaction-context\.ts$/,
    ],
    description:
      "Runtime context reinjection path where persisted or dynamically refreshed state is materialized into context that can affect later model calls.",
  },
  {
    id: "memory_flush_control",
    calleeNames: new Set([
      "runMemoryFlushIfNeeded",
      "shouldRunMemoryFlush",
      "readSessionLogSnapshot",
      "readPromptTokensFromSessionLog",
    ]),
    filePatterns: [/src\/auto-reply\/reply\/agent-runner-memory\.ts$/, /src\/auto-reply\/reply\/memory-flush\.ts$/],
    description:
      "Execution-control path where persisted session or transcript state determines whether memory flush, compaction, or follow-up control logic should run.",
  },
];

const SOURCE_RULES_BY_NAME = new Map(SOURCE_RULES.map((rule) => [rule.name, rule]));

function mapGet(mapish, key) {
  if (!mapish) return undefined;
  if (mapish instanceof Map) return mapish.get(key);
  return mapish[key];
}

function toPosixRelative(absPath) {
  return path.relative(OPENCLAW_DIR, absPath).split(path.sep).join("/");
}

function getModuleForFile(relativePath) {
  if (relativePath.startsWith("src/agents/skills/")) return "skills";
  for (const extDir of EXTENSION_DIRS) {
    if (relativePath.startsWith(`${extDir}/`)) return "app_messaging";
  }
  for (const [moduleName, directories] of Object.entries(MODULE_MAPPING)) {
    for (const dir of directories) {
      if (relativePath === dir || relativePath.startsWith(`${dir}/`)) return moduleName;
    }
  }
  return "other";
}

function getSemanticSinkGroupId(sinkId) {
  const group = SEMANTIC_SINK_GROUPS.find((item) => item.sinkIds.has(sinkId));
  return group ? group.id : "unknown";
}

function getSemanticSinkGroupDisplayName(groupId) {
  switch (groupId) {
    case "initial_task_input_sinks":
      return "Initial-task-input sinks";
    case "reasoning_state_sinks":
      return "Reasoning-state sinks";
    case "execution_control_sinks":
      return "Execution-control sinks";
    default:
      return groupId;
  }
}

function buildPathStep(id, info) {
  if (!info && id.includes("::registration@")) {
    const [file, rest] = id.split("::");
    const [namePart, linePart] = rest.split("#L");
    return {
      function: id,
      file,
      module: getModuleForFile(file),
      line: Number(linePart || 0),
      end_line: Number(linePart || 0),
      synthetic: true,
      label: namePart,
    };
  }
  return {
    function: id,
    file: info.file,
    module: info.module,
    line: info.line,
    end_line: info.endLine,
  };
}

function classifyCallEdge(text) {
  if (text === "registered-handler") return "registered-handler";
  if ((text || "").startsWith("registered-callback:")) return "registered-callback";
  if ((text || "").startsWith("callback:")) return "callback";
  return "direct-call";
}

function isIndirectCallEdge(text) {
  const kind = classifyCallEdge(text);
  return kind === "registered-handler" || kind === "registered-callback" || kind === "callback";
}

function getEdgeCandidatesBetween(summary, targetId) {
  return (summary?.calls || []).filter((call) => (call.targets || []).includes(targetId));
}

function getPreferredEdgeBetween(summary, targetId) {
  const candidates = getEdgeCandidatesBetween(summary, targetId);
  if (!candidates.length) return null;
  const indirect = candidates.find((call) => isIndirectCallEdge(call.text));
  return indirect || candidates[0];
}

function annotatePathSteps(pathIds, analyzer) {
  const { functionsById, summaryById, registrationEdgesByTarget } = analyzer;
  const firstId = pathIds[0];
  const prefixedRegistrationEdge =
    (mapGet(registrationEdgesByTarget, firstId) || [])
      .filter((edge) => isIndirectCallEdge(edge.text))
      .sort((a, b) => a.fromId.localeCompare(b.fromId))[0] || null;
  const steps = [];
  if (prefixedRegistrationEdge) {
    steps.push(buildPathStep(prefixedRegistrationEdge.fromId, mapGet(functionsById, prefixedRegistrationEdge.fromId)));
  }
  const annotated = pathIds.map((id, index) => {
    const step = buildPathStep(id, mapGet(functionsById, id));
    if (index === 0) {
      if (!prefixedRegistrationEdge) return step;
      return {
        ...step,
        incoming_edge_kind: classifyCallEdge(prefixedRegistrationEdge.text),
        incoming_edge_text: prefixedRegistrationEdge.text,
      };
    }
    const prevId = pathIds[index - 1];
    const edge = getPreferredEdgeBetween(mapGet(summaryById, prevId), id);
    if (!edge) return step;
    return {
      ...step,
      incoming_edge_kind: classifyCallEdge(edge.text),
      incoming_edge_text: edge.text,
    };
  });
  return [...steps, ...annotated];
}

function chooseIndirectPredecessor(targetId, analyzer, excludedIds = new Set()) {
  const incoming = mapGet(analyzer.reverseCallsByTarget, targetId) || [];
  const ranked = [...incoming]
    .filter((edge) => isIndirectCallEdge(edge.text) && !excludedIds.has(edge.fromId))
    .sort((a, b) => {
      const rank = (text) => {
        const kind = classifyCallEdge(text);
        if (kind === "callback") return 3;
        if (kind === "registered-callback") return 2;
        if (kind === "registered-handler") return 1;
        return 0;
      };
      if (rank(a.text) !== rank(b.text)) return rank(b.text) - rank(a.text);
      return a.fromId.localeCompare(b.fromId);
    });
  return ranked[0] || null;
}

function prependIndirectPrefix(pathIds, analyzer, maxPrefixDepth = 2) {
  const prefix = [];
  const seen = new Set(pathIds);
  let currentStart = pathIds[0];
  for (let depth = 0; depth < maxPrefixDepth; depth += 1) {
    const pred = chooseIndirectPredecessor(currentStart, analyzer, seen);
    if (!pred) break;
    prefix.unshift(pred.fromId);
    seen.add(pred.fromId);
    currentStart = pred.fromId;
  }
  return prefix.length ? [...prefix, ...pathIds] : pathIds;
}

function scorePathByIndirectness(pathIds, analyzer) {
  const { summaryById } = analyzer;
  let indirectEdges = 0;
  let indirectEdgeKinds = 0;
  for (let i = 0; i < pathIds.length - 1; i += 1) {
    const edge = getPreferredEdgeBetween(mapGet(summaryById, pathIds[i]), pathIds[i + 1]);
    if (!edge) continue;
    if (isIndirectCallEdge(edge.text)) {
      indirectEdges += 1;
      if (classifyCallEdge(edge.text) === "registered-callback") indirectEdgeKinds += 3;
      else if (classifyCallEdge(edge.text) === "callback") indirectEdgeKinds += 2;
      else if (classifyCallEdge(edge.text) === "registered-handler") indirectEdgeKinds += 1;
    }
  }
  return {
    indirectEdges,
    indirectEdgeKinds,
    length: pathIds.length,
  };
}

function dirnamePosix(filePath) {
  const index = filePath.lastIndexOf("/");
  return index >= 0 ? filePath.slice(0, index) : "";
}

function getOwningTypeName(node) {
  const classAncestor = node.getFirstAncestor((ancestor) => Node.isClassDeclaration(ancestor) || Node.isClassExpression(ancestor));
  if (classAncestor?.getName) return classAncestor.getName() || null;
  return null;
}

function getReceiverTypeName(expr) {
  try {
    const leftExpr =
      Node.isPropertyAccessExpression(expr) ? expr.getExpression() : Node.isElementAccessExpression(expr) ? expr.getExpression() : null;
    if (!leftExpr) return null;
    const type = leftExpr.getType();
    const symbol = type?.getSymbol();
    if (symbol?.getName) return symbol.getName();
  } catch {
    return null;
  }
  return null;
}

function pickFallbackTargets(callExpr, functionsByName, functionsById) {
  const expr = callExpr.getExpression();
  const calleeText = expr.getText();
  const simpleName = calleeText.split(".").pop();
  if (!simpleName) return [];

  const allCandidates = [...(functionsByName.get(simpleName) || [])];
  if (!allCandidates.length) return [];

  const callerFile = toPosixRelative(callExpr.getSourceFile().getFilePath());
  const callerDir = dirnamePosix(callerFile);
  const receiverTypeName = getReceiverTypeName(expr);

  const exactFile = allCandidates.filter((fnId) => functionsById.get(fnId)?.file === callerFile);
  if (exactFile.length && exactFile.length <= 5) return exactFile;

  const sameDir = allCandidates.filter((fnId) => dirnamePosix(functionsById.get(fnId)?.file || "") === callerDir);
  if (sameDir.length && sameDir.length <= 6) return sameDir;

  if (receiverTypeName) {
    const receiverMatches = allCandidates.filter((fnId) => functionsById.get(fnId)?.ownerTypeName === receiverTypeName);
    if (receiverMatches.length && receiverMatches.length <= 6) return receiverMatches;
  }

  if (allCandidates.length === 1) return allCandidates;
  if (allCandidates.length <= 5) return allCandidates;
  return [];
}

function getReferenceTargets(expr, nodeToFunctionId, functionsByName, functionsById) {
  if (!expr) return [];
  if (Node.isParenthesizedExpression(expr) || Node.isAsExpression(expr) || Node.isTypeAssertion(expr)) {
    return getReferenceTargets(expr.getExpression(), nodeToFunctionId, functionsByName, functionsById);
  }
  if (Node.isBinaryExpression(expr)) {
    const operator = expr.getOperatorToken().getText();
    if (operator === "??" || operator === "||" || operator === "&&" || operator === "=") {
      const left = getReferenceTargets(expr.getLeft(), nodeToFunctionId, functionsByName, functionsById);
      const right = getReferenceTargets(expr.getRight(), nodeToFunctionId, functionsByName, functionsById);
      return [...new Set([...left, ...right])];
    }
  }
  if (Node.isConditionalExpression(expr)) {
    const whenTrue = getReferenceTargets(expr.getWhenTrue(), nodeToFunctionId, functionsByName, functionsById);
    const whenFalse = getReferenceTargets(expr.getWhenFalse(), nodeToFunctionId, functionsByName, functionsById);
    return [...new Set([...whenTrue, ...whenFalse])];
  }
  const direct = nodeToFunctionId.get(expr);
  if (direct) return [direct];

  const hits = new Set();
  const symbol = expr.getSymbol?.() || expr.getType?.().getSymbol?.();
  if (symbol) {
    const baseSymbol = symbol.getAliasedSymbol ? symbol.getAliasedSymbol() || symbol : symbol;
    for (const decl of baseSymbol.getDeclarations() || []) {
      const fnId = nodeToFunctionId.get(decl);
      if (fnId) hits.add(fnId);
      const fnAncestor = decl.getFirstAncestor?.((ancestor) =>
        Node.isFunctionDeclaration(ancestor) ||
        Node.isMethodDeclaration(ancestor) ||
        Node.isArrowFunction(ancestor) ||
        Node.isFunctionExpression(ancestor)
      );
      if (fnAncestor && nodeToFunctionId.get(fnAncestor)) hits.add(nodeToFunctionId.get(fnAncestor));
    }
  }
  if (!hits.size && (Node.isIdentifier(expr) || Node.isPropertyAccessExpression(expr) || Node.isElementAccessExpression(expr))) {
    const simpleName = expr.getText().split(".").pop();
    const callerFile = toPosixRelative(expr.getSourceFile().getFilePath());
    for (const fnId of functionsByName.get(simpleName) || []) {
      if (functionsById.get(fnId)?.file === callerFile) hits.add(fnId);
    }
  }
  return [...hits];
}

function getFrameworkCallbackArgumentIndices(callExpr) {
  const calleeText = callExpr.getExpression().getText();
  const args = callExpr.getArguments();
  const indices = [];
  const registrationPatterns = [
    /app\.(get|post|put|patch|delete|use)$/i,
    /(ws|socket|server)\.(on|once)$/i,
    /^createServer$/i,
    /^register[A-Z]/,
    /^with[A-Z]/,
    /^monitor[A-Z]/,
    /registerBrowser.*Routes/,
    /withRouteTabContext/,
    /createGateway.*Handler/,
    /create.*Dispatcher/,
    /dispatch.*Handler/,
  ];
  if (!registrationPatterns.some((re) => re.test(calleeText))) return indices;
  args.forEach((arg, index) => {
    if (
      Node.isArrowFunction(arg) ||
      Node.isFunctionExpression(arg) ||
      Node.isFunctionDeclaration(arg) ||
      Node.isIdentifier(arg) ||
      Node.isPropertyAccessExpression(arg)
    ) {
      indices.push(index);
    }
  });
  return indices;
}

function getRegisteredHandlerTargets(fnInfo, nodeToFunctionId, functionsByName, functionsById) {
  const targets = new Set();
  fnInfo.node.forEachDescendant((node) => {
    if (!Node.isCallExpression(node)) return;
    const calleeText = node.getExpression().getText();
    if (
      !/(registerBrowserRoutes|createHooksRequestHandler|createGatewayHooksRequestHandler|register[A-Z]|app\.(get|post|put|patch|delete|use)|router\.(get|post|delete)|socket\.(on|once)|ws\.(on|once)|server\.(on|once))/i.test(
        calleeText,
      )
    ) {
      return;
    }
    for (const index of getFrameworkCallbackArgumentIndices(node)) {
      for (const targetId of getReferenceTargets(node.getArguments()[index], nodeToFunctionId, functionsByName, functionsById)) {
        targets.add(targetId);
      }
    }
  });
  return [...targets];
}

function getEnclosingFunctionId(node, nodeToFunctionId) {
  let current = node;
  while (current) {
    if (
      Node.isFunctionDeclaration(current) ||
      Node.isMethodDeclaration(current) ||
      Node.isArrowFunction(current) ||
      Node.isFunctionExpression(current)
    ) {
      const fnId = nodeToFunctionId.get(current);
      if (fnId) return fnId;
    }
    current = current.getParent();
  }
  return null;
}

function buildRegistrationNodeId(callExpr) {
  const sourceFile = callExpr.getSourceFile();
  const rel = toPosixRelative(sourceFile.getFilePath());
  const start = sourceFile.getLineAndColumnAtPos(callExpr.getStart());
  return `${rel}::registration@${callExpr.getExpression().getText()}#L${start.line}`;
}

function collectRegistrationEdges(sourceFiles, nodeToFunctionId, functionsByName, functionsById) {
  const edgesByTarget = new Map();
  for (const sourceFile of sourceFiles) {
    sourceFile.forEachDescendant((node) => {
      if (!Node.isCallExpression(node)) return;
      const callbackIndices = getFrameworkCallbackArgumentIndices(node);
      if (!callbackIndices.length) return;
      const calleeText = node.getExpression().getText();
      const registrationFromId = buildRegistrationNodeId(node);
      const line = node.getSourceFile().getLineAndColumnAtPos(node.getStart()).line;
      for (const index of callbackIndices) {
        const arg = node.getArguments()[index];
        if (!arg) continue;
        const targets = getReferenceTargets(arg, nodeToFunctionId, functionsByName, functionsById);
        for (const targetId of targets) {
          if (!edgesByTarget.has(targetId)) edgesByTarget.set(targetId, []);
          edgesByTarget.get(targetId).push({
            fromId: registrationFromId,
            text: `registered-callback:${calleeText}[${index}]`,
            line,
          });
        }
      }
    });
  }
  return edgesByTarget;
}

function ensureDir(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function createProject() {
  console.error("Creating ts-morph project.");
  const project = new Project({
    skipAddingFilesFromTsConfig: true,
    compilerOptions: {
      allowJs: true,
      checkJs: false,
      target: 99,
      module: 99,
      skipLibCheck: true,
      allowSyntheticDefaultImports: true,
      esModuleInterop: true,
      moduleResolution: 2,
    },
  });
  console.error("Discovering source files with rg.");
  const rgOutput = execFileSync(
    "rg",
    [
      "--files",
      "src",
      "extensions",
      "apps",
      "-g",
      "*.ts",
      "-g",
      "*.tsx",
      "-g",
      "*.js",
      "-g",
      "*.mjs",
      "-g",
      "*.cjs",
    ],
    {
      cwd: OPENCLAW_DIR,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    },
  );
  const candidateFiles = rgOutput
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .filter((rel) => !EXCLUDED_RE.test(rel))
    .filter((rel) => RELEVANT_FILE_RE.test(rel));
  console.error(`Adding ${candidateFiles.length} filtered source files to project.`);
  project.addSourceFilesAtPaths(candidateFiles.map((rel) => path.join(OPENCLAW_DIR, rel)));
  console.error("Added source files to project.");
  return project;
}

function isAnalyzableFile(sf) {
  const rel = toPosixRelative(sf.getFilePath());
  return !EXCLUDED_RE.test(rel) && RELEVANT_FILE_RE.test(rel);
}

function functionNameFromNode(node) {
  if (Node.isFunctionDeclaration(node) || Node.isMethodDeclaration(node) || Node.isFunctionExpression(node)) {
    const nameNode = node.getNameNode();
    if (nameNode) return nameNode.getText();
  }
  if (Node.isArrowFunction(node) || Node.isFunctionExpression(node)) {
    const parent = node.getParent();
    if (Node.isVariableDeclaration(parent)) return parent.getName();
    if (Node.isPropertyAssignment(parent)) return parent.getName();
    if (Node.isCallExpression(parent)) return `callback@${parent.getExpression().getText()}`;
  }
  return null;
}

function sinkRulesForFunctionInfo(fnInfo) {
  const matched = [];
  for (const sink of SINK_RULES) {
    if (!sink.filePatterns.some((re) => re.test(fnInfo.file))) continue;
    if (!fnInfo.name || sink.calleeNames.has(fnInfo.name)) matched.push(sink);
  }
  return matched;
}

function functionMatchesSink(fnInfo, sink) {
  if (!fnInfo) return false;
  return sinkRulesForFunctionInfo(fnInfo).some((item) => item.id === sink.id);
}

function syntheticFunctionName(node) {
  const sourceFile = node.getSourceFile();
  const rel = toPosixRelative(sourceFile.getFilePath());
  const start = sourceFile.getLineAndColumnAtPos(node.getStart());
  return `${rel}::${functionNameFromNode(node) || "anonymous"}#L${start.line}`;
}

function getCallbackRegistration(node) {
  let current = node;
  while (current) {
    const parent = current.getParent();
    if (!parent) break;
    if (Node.isCallExpression(parent)) {
      const index = parent.getArguments().findIndex((arg) => arg === current);
      if (index >= 0) {
        return {
          calleeText: parent.getExpression().getText(),
          argumentIndex: index,
        };
      }
    }
    current = parent;
    if (
      Node.isFunctionDeclaration(current) ||
      Node.isMethodDeclaration(current) ||
      Node.isArrowFunction(current) ||
      Node.isFunctionExpression(current)
    ) {
      break;
    }
  }
  return null;
}

function collectFunctionNodes(sourceFile) {
  const nodes = [];
  sourceFile.forEachDescendant((node) => {
    if (
      Node.isFunctionDeclaration(node) ||
      Node.isMethodDeclaration(node) ||
      Node.isArrowFunction(node) ||
      Node.isFunctionExpression(node)
    ) {
      nodes.push(node);
    }
  });
  return nodes;
}

function getResolvedCallTargets(callExpr, nodeToFunctionId, functionsByName, functionsById) {
  if (!getResolvedCallTargets.cache) {
    getResolvedCallTargets.cache = new WeakMap();
  }
  const cached = getResolvedCallTargets.cache.get(callExpr);
  if (cached) return cached;
  const hits = new Set();
  const expr = callExpr.getExpression();
  for (const targetId of getReferenceTargets(expr, nodeToFunctionId, functionsByName, functionsById)) {
    hits.add(targetId);
  }
  if (hits.size) {
    const early = [...hits];
    getResolvedCallTargets.cache.set(callExpr, early);
    return early;
  }
  const calleeText = expr.getText();
  const simpleName = calleeText.split(".").pop();
  const symbol = expr.getSymbol() || expr.getType().getSymbol();
  if (!symbol) {
    const fallback = pickFallbackTargets(callExpr, functionsByName, functionsById);
    getResolvedCallTargets.cache.set(callExpr, fallback);
    return fallback;
  }
  const baseSymbol = symbol.getAliasedSymbol ? symbol.getAliasedSymbol() || symbol : symbol;
  for (const decl of baseSymbol.getDeclarations() || []) {
    const fnId = nodeToFunctionId.get(decl);
    if (fnId) hits.add(fnId);
    const fnAncestor = decl.getFirstAncestor((ancestor) =>
      Node.isFunctionDeclaration(ancestor) ||
      Node.isMethodDeclaration(ancestor) ||
      Node.isArrowFunction(ancestor) ||
      Node.isFunctionExpression(ancestor)
    );
    if (fnAncestor && nodeToFunctionId.get(fnAncestor)) hits.add(nodeToFunctionId.get(fnAncestor));
  }
  if (!hits.size && simpleName) {
    for (const fnId of pickFallbackTargets(callExpr, functionsByName, functionsById)) hits.add(fnId);
  }
  const result = [...hits];
  getResolvedCallTargets.cache.set(callExpr, result);
  return result;
}

function classifyFunction(fnInfo) {
  const matched = [];
  const paramNames = new Set(fnInfo.params.map((param) => param.name));
  const registrationText = fnInfo.registration?.calleeText ?? "";
  for (const rule of SOURCE_RULES) {
    const fileMatch = rule.filePatterns.some((re) => re.test(fnInfo.file));
    const textMatch = rule.textPatterns.some((re) => re.test(fnInfo.text));
    const paramMatch = rule.parameterNames.some((name) => paramNames.has(name));
    const callbackMatch =
      fileMatch &&
      ((rule.name === "network_control_inputs" &&
        /(app\.(get|post|put|patch|delete|use)|createServer|ws\.(on|once)|socket\.(on|once)|server\.(on|once))/i.test(
          registrationText,
        )) ||
        (rule.name === "external_content_inputs" &&
          /(app\.(get|post|put|patch|delete|use)|registerBrowser.*Routes|withRouteTabContext)/i.test(
            registrationText,
          )) ||
        (rule.name === "user_interaction_inputs" &&
          /(\.on|monitor|registerChannel|command|action|webhook|interaction|socket|poll|enqueueDraftLaneEvent|safeDiscordInteractionCall|withTelegramApiErrorLogging|runGatewayCommand|runNodesCommand)/i.test(
            registrationText,
          )) ||
        (rule.name === "user_interaction_inputs" &&
          /(enqueueSession|enqueueGlobal|runWithInputSurfaceTraceContext)/i.test(registrationText)) ||
        (rule.name === "persistent_state_inputs" &&
          /(runWithInputSurfaceTraceContext|enqueueSession|enqueueGlobal|queued\s*\.map)/i.test(registrationText)));
    const mechanismCallbackMatch =
      (rule.name === "external_content_inputs" &&
        /^src\/browser\//.test(fnInfo.file) &&
        /(page\.on|withBaseUrl|withLoopbackBrowserAuth)/i.test(registrationText)) ||
      (rule.name === "external_content_inputs" &&
        (/^src\/media\//.test(fnInfo.file) || /^extensions\/[^/]+\/src\/media\.ts$/.test(fnInfo.file)) &&
        /(withTempDir|withTempFile|withTempDownloadPath)/i.test(registrationText)) ||
      (rule.name === "runtime_observation_inputs" &&
        (/^src\/process\//.test(fnInfo.file) || /^src\/node-host\//.test(fnInfo.file)) &&
        /(child\.on|withTempDir|withTempFile|withTempDownloadPath)/i.test(registrationText));
    const explicitNamedEntryMatch =
      (rule.name === "user_interaction_inputs" &&
        fnInfo.file === "src/agents/pi-embedded-runner/run.ts" &&
        [
          "callback@enqueueSession",
          "callback@enqueueGlobal",
          "callback@runWithInputSurfaceTraceContext",
        ].includes(fnInfo.name || "")) ||
      (fileMatch &&
        ((rule.name === "external_content_inputs" &&
        [
          "applyMediaUnderstanding",
          "applyLinkUnderstanding",
          "browserConsoleMessages",
          "browserPageErrors",
          "browserRequests",
          "browserResponseBody",
          "browserTraceStart",
          "browserTraceStop",
          "browserHighlight",
        ].includes(fnInfo.name || "")) ||
        (rule.name === "persistent_state_inputs" &&
          [
            "drainFormattedSystemEvents",
            "ensureSkillSnapshot",
            "runPreparedReply",
            "runAgentRunner",
            "runMemoryFlushIfNeeded",
            "readSessionLogSnapshot",
            "readPromptTokensFromSessionLog",
            "shouldRunMemoryFlush",
          ].includes(fnInfo.name || ""))));
    if ((fileMatch && (textMatch || paramMatch || callbackMatch)) || mechanismCallbackMatch || explicitNamedEntryMatch) {
      matched.push(rule);
    }
  }
  return matched;
}

function matchesSinkCall(callExpr, calleeText) {
  const matched = [];
  for (const sink of SINK_RULES) {
    if ([...sink.calleeNames].some((name) => calleeText === name || calleeText.endsWith(`.${name}`))) {
      matched.push(sink);
    }
  }
  return matched;
}

function addSetMap(map, key, values) {
  if (!map.has(key)) map.set(key, new Set());
  const bucket = map.get(key);
  for (const value of values) bucket.add(value);
}

function unionSets(...sets) {
  const out = new Set();
  for (const set of sets) {
    for (const value of set || []) out.add(value);
  }
  return out;
}

function serializeTaintSet(set) {
  return [...set].sort();
}

function tokenForParam(index) {
  return `param:${index}`;
}

function tokenForSource(category) {
  return `source:${category}`;
}

function expressionHasTextPattern(exprText, patterns) {
  return patterns.some((re) => re.test(exprText));
}

function extractIdentifiers(node, results = new Set()) {
  if (!node) return results;
  node.forEachDescendant((desc) => {
    if (Node.isIdentifier(desc)) results.add(desc.getText());
  });
  return results;
}

function getAccessPathKey(node) {
  if (!node) return null;
  if (Node.isIdentifier(node)) return node.getText();
  if (Node.isThisExpression(node)) return "this";
  if (Node.isPropertyAccessExpression(node)) {
    const left = getAccessPathKey(node.getExpression());
    return left ? `${left}.${node.getName()}` : null;
  }
  if (Node.isElementAccessExpression(node)) {
    const left = getAccessPathKey(node.getExpression());
    const arg = node.getArgumentExpression();
    if (!left || !arg) return null;
    if (Node.isStringLiteral(arg) || Node.isNumericLiteral(arg) || Node.isIdentifier(arg)) {
      return `${left}.${arg.getText().replace(/^['"]|['"]$/g, "")}`;
    }
  }
  if (Node.isParenthesizedExpression(node) || Node.isAsExpression(node) || Node.isTypeAssertion(node)) {
    return getAccessPathKey(node.getExpression());
  }
  return null;
}

function getAccessPathPrefixes(key) {
  if (!key) return [];
  const parts = key.split(".");
  const out = [];
  for (let i = parts.length; i >= 1; i -= 1) out.push(parts.slice(0, i).join("."));
  return out;
}

function computeFunctionSummary(fnInfo, summaryById, directSourceRules, nodeToFunctionId, functionsById, functionsByName) {
  const sourceTokens = new Set(directSourceRules.map((rule) => tokenForSource(rule.name)));
  const env = new Map();
  fnInfo.params.forEach((param, index) => {
    env.set(param.name, new Set([tokenForParam(index)]));
  });

  function evalExpr(expr) {
    if (!expr) return new Set();
    const text = expr.getText();
    const taint = new Set();

    for (const rule of directSourceRules) {
      if (expressionHasTextPattern(text, rule.sourceExprPatterns)) {
        taint.add(tokenForSource(rule.name));
      }
    }

    if (Node.isIdentifier(expr)) {
      const name = expr.getText();
      if (env.has(name)) {
        for (const token of env.get(name)) taint.add(token);
      }
    }

    const accessPathKey = getAccessPathKey(expr);
    for (const key of getAccessPathPrefixes(accessPathKey)) {
      if (!env.has(key)) continue;
      for (const token of env.get(key)) taint.add(token);
    }

    if (Node.isThisExpression(expr)) {
      return taint;
    }

    if (
      Node.isPropertyAccessExpression(expr) ||
      Node.isElementAccessExpression(expr) ||
      Node.isBinaryExpression(expr) ||
      Node.isConditionalExpression(expr) ||
      Node.isArrayLiteralExpression(expr) ||
      Node.isObjectLiteralExpression(expr) ||
      Node.isTemplateExpression(expr) ||
      Node.isParenthesizedExpression(expr) ||
      Node.isAsExpression(expr) ||
      Node.isTypeAssertion(expr) ||
      Node.isAwaitExpression(expr) ||
      Node.isNewExpression(expr)
    ) {
      for (const child of expr.getChildrenOfKind(SyntaxKind.Identifier)) {
        const name = child.getText();
        if (env.has(name)) {
          for (const token of env.get(name)) taint.add(token);
        }
      }
      for (const child of expr.getChildren()) {
        for (const token of evalExpr(child)) taint.add(token);
      }
    }

    if (Node.isCallExpression(expr)) {
      const calleeText = expr.getExpression().getText();
      const argTaints = expr.getArguments().map((arg) => evalExpr(arg));
      const directParamInvokeIndex =
        Node.isIdentifier(expr.getExpression()) ? fnInfo.params.findIndex((param) => param.name === expr.getExpression().getText()) : -1;
      if (directParamInvokeIndex >= 0) summary.invokedFunctionParams.add(directParamInvokeIndex);

      for (const sink of matchesSinkCall(expr, calleeText)) {
        const combined = unionSets(...argTaints);
        if (combined.size > 0) {
          addSetMap(summary.directSinkTaints, sink.id, combined);
        }
      }

      const targets = getResolvedCallTargets(expr, nodeToFunctionId, functionsByName, functionsById);
      const combined = unionSets(...argTaints);
      if (combined.size > 0) {
        for (const targetId of targets) {
          const targetInfo = functionsById.get(targetId);
          if (!targetInfo) continue;
          for (const sink of sinkRulesForFunctionInfo(targetInfo)) {
            addSetMap(summary.directSinkTaints, sink.id, combined);
          }
        }
      }
      summary.calls.push({
        text: calleeText,
        targets,
        argTaints: argTaints.map((set) => new Set(set)),
        line: expr.getSourceFile().getLineAndColumnAtPos(expr.getStart()).line,
      });
      for (const callbackArgIndex of getFrameworkCallbackArgumentIndices(expr)) {
        const callbackTargets = getReferenceTargets(
          expr.getArguments()[callbackArgIndex],
          nodeToFunctionId,
          functionsByName,
          functionsById,
        );
        if (!callbackTargets.length) continue;
        summary.calls.push({
          text: `registered-callback:${calleeText}[${callbackArgIndex}]`,
          targets: callbackTargets,
          argTaints: [],
          line: expr.getSourceFile().getLineAndColumnAtPos(expr.getStart()).line,
        });
      }

      for (const targetId of targets) {
        const calleeSummary = summaryById.get(targetId);
        if (!calleeSummary) continue;
        for (const [sinkId, paramIndices] of calleeSummary.paramsToSinks.entries()) {
          for (const index of paramIndices) {
            if (index < argTaints.length) {
              addSetMap(summary.directSinkTaints, sinkId, argTaints[index]);
            }
          }
        }
        for (const sinkId of calleeSummary.sourceToSinks) {
          addSetMap(summary.directSinkTaints, sinkId, calleeSummary.sourceTokens);
        }
        for (const callbackParamIndex of calleeSummary.invokedFunctionParams) {
          if (callbackParamIndex >= expr.getArguments().length) continue;
          const callbackTargets = getReferenceTargets(
            expr.getArguments()[callbackParamIndex],
            nodeToFunctionId,
            functionsByName,
            functionsById,
          );
          if (!callbackTargets.length) continue;
          summary.calls.push({
            text: `callback:${calleeText}[${callbackParamIndex}]`,
            targets: callbackTargets,
            argTaints: [],
            line: expr.getSourceFile().getLineAndColumnAtPos(expr.getStart()).line,
          });
        }
        for (const index of calleeSummary.mutatedParamsFromSource) {
          if (index < expr.getArguments().length) {
            assignTarget(expr.getArguments()[index], calleeSummary.sourceTokens);
          }
        }
        if (calleeSummary.returnFromSource) {
          for (const token of calleeSummary.sourceTokens) taint.add(token);
        }
        for (const index of calleeSummary.returnFromParams) {
          if (index < argTaints.length) {
            for (const token of argTaints[index]) taint.add(token);
          }
        }
      }

      if (!targets.length) {
        const localPatterns = [
          /readJsonBody\(/,
          /loadConfig\(/,
          /JSON5/,
          /process\.env/,
          /process\.argv/,
          /process\.stdin/,
          /fetch\(/,
        ];
        if (expressionHasTextPattern(text, localPatterns)) {
          for (const rule of directSourceRules) taint.add(tokenForSource(rule.name));
        }
      }
    }

    return taint;
  }

  const summary = {
    sourceTokens: new Set(sourceTokens),
    directSinkTaints: new Map(),
    paramsToSinks: new Map(),
    sourceToSinks: new Set(),
    returnFromParams: new Set(),
    returnFromSource: false,
    mutatedParamsFromSource: new Set(),
    invokedFunctionParams: new Set(),
    registeredHandlers: new Set(),
    calls: [],
  };

  function recordSinkTokens(sinkId, taints) {
    const hasSource = [...taints].some((token) => token.startsWith("source:"));
    if (hasSource) summary.sourceToSinks.add(sinkId);
    for (const token of taints) {
      if (!token.startsWith("param:")) continue;
      const index = Number(token.split(":")[1]);
      if (!summary.paramsToSinks.has(sinkId)) summary.paramsToSinks.set(sinkId, new Set());
      summary.paramsToSinks.get(sinkId).add(index);
    }
  }

  function assignTarget(node, taint) {
    if (!node) return;
    const accessPathKey = getAccessPathKey(node);
    if (accessPathKey) {
      env.set(accessPathKey, new Set(taint));
      const root = accessPathKey.split(".")[0];
      if (root && !env.has(root)) env.set(root, new Set(taint));
    }
    if (Node.isIdentifier(node)) {
      env.set(node.getText(), new Set(taint));
      return;
    }
    if (Node.isObjectBindingPattern(node) || Node.isArrayBindingPattern(node)) {
      for (const identifier of extractIdentifiers(node)) {
        env.set(identifier, new Set(taint));
      }
      return;
    }
    for (const identifier of extractIdentifiers(node)) {
      env.set(identifier, new Set(taint));
    }
  }

  function recordMutationTarget(node, taint) {
    const hasSource = [...taint].some((token) => token.startsWith("source:"));
    if (!hasSource || !node) return;
    const identifiers = extractIdentifiers(node);
    fnInfo.params.forEach((param, index) => {
      if (identifiers.has(param.name)) summary.mutatedParamsFromSource.add(index);
    });
  }

  function visit(node) {
    if (!node) return;
    if (Node.isVariableStatement(node)) {
      for (const decl of node.getDeclarations()) {
        assignTarget(decl.getNameNode(), evalExpr(decl.getInitializer()));
      }
      return;
    }
    if (Node.isVariableDeclaration(node)) {
      assignTarget(node.getNameNode(), evalExpr(node.getInitializer()));
      return;
    }
    if (Node.isBinaryExpression(node) && node.getOperatorToken().getText() === "=") {
      const taint = evalExpr(node.getRight());
      assignTarget(node.getLeft(), taint);
      recordMutationTarget(node.getLeft(), taint);
      return;
    }
    if (Node.isExpressionStatement(node)) {
      evalExpr(node.getExpression());
      return;
    }
    if (Node.isReturnStatement(node)) {
      const taint = evalExpr(node.getExpression());
      for (const token of taint) {
        if (token.startsWith("source:")) summary.returnFromSource = true;
        if (token.startsWith("param:")) summary.returnFromParams.add(Number(token.split(":")[1]));
      }
      return;
    }
    if (Node.isIfStatement(node)) {
      evalExpr(node.getExpression());
      visit(node.getThenStatement());
      visit(node.getElseStatement());
      return;
    }
    if (Node.isForStatement(node) || Node.isForInStatement(node) || Node.isForOfStatement(node) || Node.isWhileStatement(node) || Node.isDoStatement(node)) {
      node.forEachChild(visit);
      return;
    }
    if (Node.isTryStatement(node)) {
      visit(node.getTryBlock());
      if (node.getCatchClause()) visit(node.getCatchClause());
      if (node.getFinallyBlock()) visit(node.getFinallyBlock());
      return;
    }
    if (Node.isBlock(node) || Node.isCaseClause(node) || Node.isDefaultClause(node) || Node.isCatchClause(node) || Node.isSourceFile(node)) {
      for (const stmt of node.getStatements ? node.getStatements() : node.getChildren()) {
        visit(stmt);
      }
      return;
    }
    node.forEachChild(visit);
  }

  visit(fnInfo.node.getBody());
  for (const targetId of getRegisteredHandlerTargets(fnInfo, nodeToFunctionId, functionsByName, functionsById)) {
    summary.registeredHandlers.add(targetId);
    summary.calls.push({
      text: "registered-handler",
      targets: [targetId],
      argTaints: [],
      line: fnInfo.line,
    });
  }

  // A function that directly matches both a source rule and a sink rule forms a single-node path.
  for (const sink of sinkRulesForFunctionInfo(fnInfo)) {
    recordSinkTokens(sink.id, summary.sourceTokens);
  }

  for (const [sinkId, taints] of summary.directSinkTaints.entries()) {
    recordSinkTokens(sinkId, taints);
  }

  return summary;
}

function buildAnalyzer() {
  const project = createProject();
  console.error("Filtering analyzable source files.");
  const sourceFiles = project.getSourceFiles().filter(isAnalyzableFile);
  console.error(`Analyzing ${sourceFiles.length} relevant source files...`);

  const functions = [];
  const nodeToFunctionId = new Map();
  const functionsById = new Map();
  const functionsByName = new Map();

  let sourceFileIndex = 0;
  for (const sf of sourceFiles) {
    sourceFileIndex += 1;
    if (sourceFileIndex % 250 === 0) {
      console.error(`Collecting functions: ${sourceFileIndex}/${sourceFiles.length}`);
    }
    for (const node of collectFunctionNodes(sf)) {
      const file = toPosixRelative(sf.getFilePath());
      const id = syntheticFunctionName(node);
      const line = sf.getLineAndColumnAtPos(node.getStart()).line;
      const endLine = sf.getLineAndColumnAtPos(node.getEnd()).line;
      const name = functionNameFromNode(node);
      const ownerTypeName = getOwningTypeName(node);
      const registration = getCallbackRegistration(node);
      const params = node.getParameters().map((param) => ({ name: param.getName(), text: param.getText() }));
      const text = node.getText();
      const info = { id, file, module: getModuleForFile(file), line, endLine, node, name, ownerTypeName, registration, params, text };
      functions.push(info);
      functionsById.set(id, info);
      nodeToFunctionId.set(node, id);
      const baseName = name;
      if (baseName) {
        if (!functionsByName.has(baseName)) functionsByName.set(baseName, []);
        functionsByName.get(baseName).push(id);
      }
    }
  }
  console.error(`Collected ${functions.length} function-like nodes.`);

  const directSourceRulesById = new Map();
  for (const fn of functions) {
    directSourceRulesById.set(fn.id, classifyFunction(fn));
  }
  console.error("Classified direct source rules.");

  const summaryById = new Map();
  for (const fn of functions) {
      summaryById.set(fn.id, {
      sourceTokens: new Set(),
      directSinkTaints: new Map(),
      paramsToSinks: new Map(),
      sourceToSinks: new Set(),
      returnFromParams: new Set(),
      returnFromSource: false,
      mutatedParamsFromSource: new Set(),
      invokedFunctionParams: new Set(),
      registeredHandlers: new Set(),
      calls: [],
    });
  }

  const limit = Number(process.env.TAINT_MAX_ITERATIONS || 100);
  if (!Number.isSafeInteger(limit) || limit < 1) throw new Error("Invalid iteration limit");
  let iterations = 0;
  while (true) {
    iterations += 1;
    console.error(`Computing summaries: iteration ${iterations}`);
    let changed = false;
    for (const fn of functions) {
      const next = computeFunctionSummary(fn, summaryById, directSourceRulesById.get(fn.id), nodeToFunctionId, functionsById, functionsByName);
      const prev = summaryById.get(fn.id);
      const stable =
        JSON.stringify({
          sourceTokens: serializeTaintSet(prev.sourceTokens),
          sourceToSinks: [...prev.sourceToSinks].sort(),
          paramsToSinks: [...prev.paramsToSinks.entries()].map(([sinkId, set]) => [sinkId, [...set].sort((a, b) => a - b)]).sort(),
          returnFromParams: [...prev.returnFromParams].sort((a, b) => a - b),
          returnFromSource: prev.returnFromSource,
          mutatedParamsFromSource: [...prev.mutatedParamsFromSource].sort((a, b) => a - b),
          invokedFunctionParams: [...prev.invokedFunctionParams].sort((a, b) => a - b),
          registeredHandlers: [...prev.registeredHandlers].sort(),
          directSinkTaints: [...prev.directSinkTaints.entries()].map(([sinkId, set]) => [sinkId, serializeTaintSet(set)]).sort(),
        }) ===
        JSON.stringify({
          sourceTokens: serializeTaintSet(next.sourceTokens),
          sourceToSinks: [...next.sourceToSinks].sort(),
          paramsToSinks: [...next.paramsToSinks.entries()].map(([sinkId, set]) => [sinkId, [...set].sort((a, b) => a - b)]).sort(),
          returnFromParams: [...next.returnFromParams].sort((a, b) => a - b),
          returnFromSource: next.returnFromSource,
          mutatedParamsFromSource: [...next.mutatedParamsFromSource].sort((a, b) => a - b),
          invokedFunctionParams: [...next.invokedFunctionParams].sort((a, b) => a - b),
          registeredHandlers: [...next.registeredHandlers].sort(),
          directSinkTaints: [...next.directSinkTaints.entries()].map(([sinkId, set]) => [sinkId, serializeTaintSet(set)]).sort(),
        });
      if (!stable) changed = true;
      summaryById.set(fn.id, next);
    }
    if (!changed) break;
    if (iterations >= limit) {
      throw new Error(`No convergence after ${iterations} iterations. No new results written.`);
    }
  }
  console.error(`Converged after ${iterations} iterations.`);

  const attributedSinksById = new Map();
  for (const fn of functions) {
    const summary = summaryById.get(fn.id);
    attributedSinksById.set(
      fn.id,
      new Set([
        ...summary.sourceToSinks,
        ...summary.paramsToSinks.keys(),
        ...sinkRulesForFunctionInfo(fn).map((sink) => sink.id),
      ]),
    );
  }

  const reverseCallsByTarget = new Map();
  for (const fn of functions) {
    const summary = summaryById.get(fn.id);
    for (const call of summary.calls || []) {
      for (const targetId of call.targets || []) {
        if (!reverseCallsByTarget.has(targetId)) reverseCallsByTarget.set(targetId, []);
        reverseCallsByTarget.get(targetId).push({
          fromId: fn.id,
          text: call.text,
          line: call.line,
        });
      }
    }
  }
  const registrationEdgesByTarget = collectRegistrationEdges(sourceFiles, nodeToFunctionId, functionsByName, functionsById);

  return {
    iterations,
    functions,
    functionsById,
    functionsByName,
    summaryById,
    directSourceRulesById,
    attributedSinksById,
    reverseCallsByTarget,
    registrationEdgesByTarget,
  };
}

function findRepresentativePath(startId, targetSinkId, analyzer) {
  const candidates = enumerateSinkPaths(startId, targetSinkId, analyzer, {
    maxPaths: 64,
    maxDepth: 12,
  });
  const ranked = [...candidates].sort((a, b) => {
    const scoreA = scorePathByIndirectness(a, analyzer);
    const scoreB = scorePathByIndirectness(b, analyzer);
    if (scoreA.indirectEdges !== scoreB.indirectEdges) return scoreB.indirectEdges - scoreA.indirectEdges;
    if (scoreA.indirectEdgeKinds !== scoreB.indirectEdgeKinds) return scoreB.indirectEdgeKinds - scoreA.indirectEdgeKinds;
    if (scoreA.length !== scoreB.length) return scoreA.length - scoreB.length;
    return a.join("->").localeCompare(b.join("->"));
  });
  return ranked[0] || [startId];
}

function enumerateSinkPaths(startId, targetSinkId, analyzer, options = {}) {
  const maxPaths = options.maxPaths ?? 16;
  const maxDepth = options.maxDepth ?? 12;
  const { functionsById, summaryById, attributedSinksById } = analyzer;
  const paths = [];
  const seen = new Set();
  const stack = [{ id: startId, path: [startId] }];

  while (stack.length && paths.length < maxPaths) {
    const current = stack.pop();
    const summary = mapGet(summaryById, current.id);
    const currentInfo = mapGet(functionsById, current.id);
    if (!summary || !currentInfo) continue;

    const currentIsSinkFunction = sinkRulesForFunctionInfo(currentInfo).some((sink) => sink.id === targetSinkId);
    if (currentIsSinkFunction) {
      const key = current.path.join("->");
      if (!seen.has(key)) {
        seen.add(key);
        paths.push(current.path);
      }
      continue;
    }

    if (current.path.length >= maxDepth) continue;

    const nextStates = [];
    for (const call of summary.calls || []) {
      for (const targetId of call.targets || []) {
        if (current.path.includes(targetId)) continue;
        const callee = mapGet(summaryById, targetId);
        const calleeInfo = mapGet(functionsById, targetId);
        if (!callee || !calleeInfo) continue;
        const targetIsSinkFunction = sinkRulesForFunctionInfo(calleeInfo).some((sink) => sink.id === targetSinkId);
        const targetCarriesSink =
          new Set(mapGet(attributedSinksById, targetId) || []).has(targetSinkId) ||
          callee.sourceToSinks.has(targetSinkId) ||
          [...(callee.paramsToSinks.get(targetSinkId) || [])].some((index) => {
            const argTaint = call.argTaints[index];
            return argTaint && [...argTaint].some((token) => token.startsWith("source:") || token.startsWith("param:"));
          });
        if (!targetIsSinkFunction && !targetCarriesSink) continue;
        nextStates.push({
          id: targetId,
          path: [...current.path, targetId],
          indirect: isIndirectCallEdge(call.text),
          edgeKind: classifyCallEdge(call.text),
        });
      }
    }
    nextStates.sort((a, b) => {
      if (a.indirect !== b.indirect) return a.indirect ? 1 : -1;
      if (a.edgeKind !== b.edgeKind) return a.edgeKind.localeCompare(b.edgeKind);
      return a.id.localeCompare(b.id);
    });
    let enqueued = false;
    for (const next of nextStates) {
      stack.push({ id: next.id, path: next.path });
      enqueued = true;
    }
    if (!enqueued && summary.sourceToSinks.has(targetSinkId)) {
      const key = current.path.join("->");
      if (!seen.has(key)) {
        seen.add(key);
        paths.push(current.path);
      }
    }
  }

  return paths.length ? paths : [[startId]];
}

function compactAnalyzerForWorkers(analyzer) {
  const functionsById = {};
  for (const fn of analyzer.functions) {
    functionsById[fn.id] = {
      id: fn.id,
      file: fn.file,
      module: fn.module,
      line: fn.line,
      endLine: fn.endLine,
      name: fn.name,
    };
  }

  const directSourceRuleNamesById = {};
  for (const [fnId, rules] of analyzer.directSourceRulesById.entries()) {
    directSourceRuleNamesById[fnId] = rules.map((rule) => rule.name);
  }

  const summaryById = {};
  for (const [fnId, summary] of analyzer.summaryById.entries()) {
    summaryById[fnId] = {
      sourceToSinks: [...summary.sourceToSinks],
      paramsToSinks: [...summary.paramsToSinks.entries()].map(([sinkId, set]) => [sinkId, [...set]]),
      calls: summary.calls.map((call) => ({
        text: call.text,
        targets: call.targets,
        argTaints: call.argTaints.map((set) => [...set]),
        line: call.line,
      })),
    };
  }

  const attributedSinksById = {};
  for (const [fnId, sinkSet] of analyzer.attributedSinksById.entries()) {
    attributedSinksById[fnId] = [...sinkSet];
  }

  const reverseCallsByTarget = {};
  for (const [fnId, callers] of analyzer.reverseCallsByTarget.entries()) {
    reverseCallsByTarget[fnId] = callers;
  }

  const registrationEdgesByTarget = {};
  for (const [fnId, callers] of analyzer.registrationEdgesByTarget.entries()) {
    registrationEdgesByTarget[fnId] = callers;
  }

  return {
    functions: analyzer.functions.map((fn) => fn.id),
    functionsById,
    directSourceRuleNamesById,
    summaryById,
    attributedSinksById,
    reverseCallsByTarget,
    registrationEdgesByTarget,
  };
}

function hydrateCompactAnalyzer(snapshot) {
  const summaryById = {};
  for (const [fnId, summary] of Object.entries(snapshot.summaryById)) {
    summaryById[fnId] = {
      sourceToSinks: new Set(summary.sourceToSinks),
      paramsToSinks: new Map(summary.paramsToSinks.map(([sinkId, arr]) => [sinkId, new Set(arr)])),
      calls: summary.calls.map((call) => ({
        ...call,
        argTaints: call.argTaints.map((tokens) => new Set(tokens)),
      })),
    };
  }
  return {
    functions: snapshot.functions.map((id) => snapshot.functionsById[id]),
    functionsById: snapshot.functionsById,
    directSourceRulesById: snapshot.directSourceRuleNamesById,
    summaryById,
    attributedSinksById: snapshot.attributedSinksById,
    reverseCallsByTarget: new Map(Object.entries(snapshot.reverseCallsByTarget || {})),
    registrationEdgesByTarget: new Map(Object.entries(snapshot.registrationEdgesByTarget || {})),
  };
}

function generateFindingsForFunctionIds(analyzer, functionIds, options = {}) {
  const findings = [];
  let processed = 0;
  for (const fnId of functionIds) {
    processed += 1;
    if (options.progressEvery && processed % options.progressEvery === 0 && options.progressLabel) {
      console.error(`${options.progressLabel}: ${processed}/${functionIds.length}`);
    }
    const fn = mapGet(analyzer.functionsById, fnId);
    const sourceRuleRefs = mapGet(analyzer.directSourceRulesById, fnId) || [];
    const sourceRules = sourceRuleRefs.map((ruleRef) =>
      typeof ruleRef === "string" ? SOURCE_RULES_BY_NAME.get(ruleRef) : ruleRef,
    ).filter(Boolean);
    const summary = mapGet(analyzer.summaryById, fnId);
    if (!fn || !sourceRules.length || !summary) continue;

    const reachableSinks = [];
    for (const sink of SINK_RULES) {
      const paramIndices = [...(summary.paramsToSinks.get(sink.id) || [])].sort((a, b) => a - b);
      const reachesViaSource = summary.sourceToSinks.has(sink.id);
      if (!reachesViaSource && !paramIndices.length) continue;
      const rawPathIds =
        reachesViaSource || paramIndices.length ? findRepresentativePath(fn.id, sink.id, analyzer) : [fn.id];
      const rawAllPathIds =
        reachesViaSource || paramIndices.length ? enumerateSinkPaths(fn.id, sink.id, analyzer) : [[fn.id]];
      const semanticSinkGroup = getSemanticSinkGroupId(sink.id);
      const validatedAllPathIds = rawAllPathIds.filter((pathIdsForSink) => {
        const terminalId = pathIdsForSink[pathIdsForSink.length - 1];
        return functionMatchesSink(mapGet(analyzer.functionsById, terminalId), sink);
      });
      if (semanticSinkGroup === "reasoning_state_sinks" && !validatedAllPathIds.length) {
        continue;
      }
      const pathIds =
        validatedAllPathIds.find((pathIdsForSink) => pathIdsForSink.join("->") === rawPathIds.join("->")) ||
        validatedAllPathIds[0] ||
        rawPathIds;
      const allPathIds = validatedAllPathIds.length ? validatedAllPathIds : rawAllPathIds;
      reachableSinks.push({
        sink: sink.id,
        description: sink.description,
        semantic_sink_group: semanticSinkGroup,
        semantic_sink_group_display_name: getSemanticSinkGroupDisplayName(semanticSinkGroup),
        taint_basis: reachesViaSource ? "source_expr_or_file_input" : "entry_parameters",
        parameter_indices: paramIndices,
        path: annotatePathSteps(pathIds, analyzer),
        paths: allPathIds.map((pathIdsForSink) => annotatePathSteps(pathIdsForSink, analyzer)),
      });
    }
    if (!reachableSinks.length) continue;

    for (const rule of sourceRules) {
      findings.push({
        source_category: rule.name,
        source_description: rule.description,
        file: fn.file,
        module: fn.module,
        function: fn.id,
        line: fn.line,
        sinks: reachableSinks,
      });
    }
  }
  return findings;
}

function isCallbackLikeFunctionId(fnId) {
  return /::callback@/.test(fnId) || /^.+::registration@/.test(fnId) || /::anonymous#/.test(fnId);
}

function getParentCallersForFunctionId(fnId, analyzer) {
  const callers = [];
  for (const edge of mapGet(analyzer.reverseCallsByTarget, fnId) || []) {
    callers.push({
      fromId: edge.fromId,
      edgeKind: classifyCallEdge(edge.text),
      text: edge.text,
      indirect: isIndirectCallEdge(edge.text),
    });
  }
  for (const edge of mapGet(analyzer.registrationEdgesByTarget, fnId) || []) {
    callers.push({
      fromId: edge.fromId,
      edgeKind: classifyCallEdge(edge.text),
      text: edge.text,
      indirect: true,
    });
  }
  return callers;
}

function findNearestCallbackAncestor(fnId, analyzer, maxDepth = 6) {
  const queue = [{ id: fnId, depth: 0 }];
  const seen = new Set([fnId]);
  while (queue.length) {
    const current = queue.shift();
    if (current.depth >= maxDepth) continue;
    for (const parent of getParentCallersForFunctionId(current.id, analyzer)) {
      const callbackLike = parent.indirect || isCallbackLikeFunctionId(parent.fromId);
      if (callbackLike) {
        return {
          ancestor: parent.fromId,
          edge_kind: parent.edgeKind,
          via: parent.text,
          depth: current.depth + 1,
        };
      }
      if (!seen.has(parent.fromId)) {
        seen.add(parent.fromId);
        queue.push({ id: parent.fromId, depth: current.depth + 1 });
      }
    }
  }
  return null;
}

function countCandidatePathsForFinding(finding) {
  let total = 0;
  for (const sink of finding.sinks || []) {
    if (Array.isArray(sink.paths) && sink.paths.length) {
      total += sink.paths.length;
    } else if (sink.path) {
      total += 1;
    }
  }
  return total;
}

function computeIndirectCallSummary(findings, analyzer, maxDepth = 6) {
  let indirectFindings = 0;
  let totalPaths = 0;
  let indirectPaths = 0;
  const sampleWitnesses = [];

  for (const finding of findings) {
    const selfIndirect = isCallbackLikeFunctionId(finding.function);
    const ancestor = selfIndirect ? null : findNearestCallbackAncestor(finding.function, analyzer, maxDepth);
    const findingPathCount = countCandidatePathsForFinding(finding);
    totalPaths += findingPathCount;
    if (selfIndirect || ancestor) {
      indirectFindings += 1;
      indirectPaths += findingPathCount;
      if (sampleWitnesses.length < 12) {
        sampleWitnesses.push({
          function: finding.function,
          category: finding.source_category,
          witness: selfIndirect
            ? {
                ancestor: finding.function,
                edge_kind: "callback-body",
                via: "source function is itself a callback or registration body",
                depth: 0,
              }
            : ancestor,
        });
      }
    }
  }

  return {
    ancestor_depth_bound: maxDepth,
    indirect_findings: indirectFindings,
    total_findings: findings.length,
    indirect_candidate_paths: indirectPaths,
    total_candidate_paths: totalPaths,
    sample_witnesses: sampleWitnesses,
  };
}

function splitIntoChunks(items, chunkCount) {
  const chunks = Array.from({ length: chunkCount }, () => []);
  items.forEach((item, index) => {
    chunks[index % chunkCount].push(item);
  });
  return chunks.filter((chunk) => chunk.length > 0);
}

async function generateFindingsParallel(analyzer) {
  const requestedWorkers = Number(process.env.TAINT_WORKERS || "");
  const workerCount = Number.isFinite(requestedWorkers) && requestedWorkers > 0
    ? requestedWorkers
    : Math.min(60, Math.max(1, os.cpus().length - 1));

  if (workerCount <= 1) {
    return generateFindingsForFunctionIds(analyzer, analyzer.functions.map((fn) => fn.id), {
      progressEvery: 2000,
      progressLabel: "Generating findings",
    });
  }

  const snapshot = compactAnalyzerForWorkers(analyzer);
  const snapshotPath = path.join(ROOT_DIR, "data", "processed", ".external_input_taint_snapshot.json");
  ensureDir(snapshotPath);
  fs.writeFileSync(snapshotPath, JSON.stringify(snapshot), "utf8");
  console.error(`Generating findings with ${workerCount} workers.`);

  const chunks = splitIntoChunks(snapshot.functions, workerCount);
  const findingsPerWorker = await Promise.all(
    chunks.map((chunk, index) =>
      new Promise((resolve, reject) => {
        const worker = new Worker(__filename, {
          workerData: {
            mode: "generate_findings",
            snapshotPath,
            functionIds: chunk,
            workerIndex: index + 1,
            workerTotal: chunks.length,
          },
        });
        worker.once("message", resolve);
        worker.once("error", reject);
        worker.once("exit", (code) => {
          if (code !== 0) reject(new Error(`finding worker exited with code ${code}`));
        });
      }),
    ),
  );

  try {
    fs.unlinkSync(snapshotPath);
  } catch {}
  return findingsPerWorker.flat();
}

async function generateResults() {
  const analyzer = buildAnalyzer();
  const findings = await generateFindingsParallel(analyzer);
  const categories = new Map(
    INPUT_SURFACE_TAXONOMY.map((item) => [
      item.id,
      { count: 0, modules: new Set(), findings: [], description: item.description },
    ]),
  );

  for (const finding of findings) {
    const bucket = categories.get(finding.source_category);
    bucket.count += 1;
    bucket.modules.add(finding.module);
    if (bucket.findings.length < 12) bucket.findings.push(finding);
  }

  findings.sort((a, b) => {
    if (a.source_category !== b.source_category) return a.source_category.localeCompare(b.source_category);
    if (a.module !== b.module) return a.module.localeCompare(b.module);
    return a.file.localeCompare(b.file);
  });

  const categorySummary = [...categories.entries()]
    .map(([category, bucket]) => ({
      category,
      description: bucket.description,
      count: bucket.count,
      modules: [...bucket.modules].sort(),
      findings: bucket.findings,
    }))
    .sort(
      (a, b) =>
        INPUT_SURFACE_TAXONOMY.findIndex((item) => item.id === a.category) -
        INPUT_SURFACE_TAXONOMY.findIndex((item) => item.id === b.category),
    );

  const moduleSummary = new Map();
  for (const finding of findings) {
    const key = finding.module;
    if (!moduleSummary.has(key)) moduleSummary.set(key, { module: key, count: 0, categories: new Set() });
    const bucket = moduleSummary.get(key);
    bucket.count += 1;
    bucket.categories.add(finding.source_category);
  }

  const semanticSinkSummary = SEMANTIC_SINK_GROUPS.map((group) => {
    const categoriesTouched = new Set();
    const modulesTouched = new Set();
    let count = 0;
    for (const finding of findings) {
      const touchesGroup = finding.sinks.some((sink) => sink.semantic_sink_group === group.id);
      if (!touchesGroup) continue;
      count += 1;
      categoriesTouched.add(finding.source_category);
      modulesTouched.add(finding.module);
    }
    return {
      semantic_sink_group: group.id,
      display_name: getSemanticSinkGroupDisplayName(group.id),
      description: group.description,
      sink_ids: [...group.sinkIds].sort(),
      findings_count: count,
      categories: [...categoriesTouched].sort(),
      modules: [...modulesTouched].sort(),
    };
  });

  const categoryToSemanticSinks = INPUT_SURFACE_TAXONOMY.map((item) => {
    const groupIds = new Set();
    const sinkIds = new Set();
    for (const finding of findings) {
      if (finding.source_category !== item.id) continue;
      for (const sink of finding.sinks) {
        groupIds.add(sink.semantic_sink_group);
        sinkIds.add(sink.sink);
      }
    }
    return {
      category: item.id,
      semantic_sink_groups: [...groupIds]
        .sort()
        .map((groupId) => ({
          id: groupId,
          display_name: getSemanticSinkGroupDisplayName(groupId),
        })),
      sink_ids: [...sinkIds].sort(),
    };
  });

  const indirectCallSummary = computeIndirectCallSummary(findings, analyzer, 6);

  return {
    root: OPENCLAW_DIR,
    summary: {
      functions_analyzed: analyzer.functions.length,
      converged: true,
      iterations: analyzer.iterations,
      source_findings: findings.length,
      source_functions_with_sink_reachability: new Set(
        findings.map((f) => JSON.stringify([f.file, f.line, f.function])),
      ).size,
      indirect_call_summary: indirectCallSummary,
      categories: categorySummary.map((item) => ({
        category: item.category,
        count: item.count,
        modules: item.modules,
      })),
      modules: [...moduleSummary.values()]
        .map((item) => ({ module: item.module, count: item.count, categories: [...item.categories].sort() }))
        .sort((a, b) => b.count - a.count),
      semantic_sink_groups: semanticSinkSummary,
      category_to_semantic_sinks: categoryToSemanticSinks,
    },
    findings,
  };
}

function writeOutputs(results) {
  console.error("Writing taint outputs.");
  ensureDir(REPORT_PATH);
  ensureDir(JSON_PATH);
  fs.writeFileSync(JSON_PATH, JSON.stringify(results, null, 2), "utf8");

  const lines = [];
  lines.push("# OpenClaw External Input Surface Taint Analysis");
  lines.push("");
  lines.push("This report uses function-level AST analysis with interprocedural taint summaries over the OpenClaw codebase.");
  lines.push("");
  lines.push(`- Functions analyzed: ${results.summary.functions_analyzed}`);
  lines.push(`- Converged after ${results.summary.iterations} iterations`);
  lines.push(`- Source findings (including multiple labels): ${results.summary.source_findings}`);
  lines.push(`- Source functions with sink reachability: ${results.summary.source_functions_with_sink_reachability}`);
  if (results.summary.indirect_call_summary) {
    const indirect = results.summary.indirect_call_summary;
    lines.push(
      `- Broad indirect-call findings: ${indirect.indirect_findings}/${indirect.total_findings} (counting sources that are callback/registration bodies or have such an ancestor within ${indirect.ancestor_depth_bound} caller levels)`,
    );
    lines.push(
      `- Broad indirect-call candidate paths: ${indirect.indirect_candidate_paths}/${indirect.total_candidate_paths}`,
    );
  }
  lines.push("");
  if (results.summary.indirect_call_summary) {
    const indirect = results.summary.indirect_call_summary;
    lines.push("## Indirect-Call Reachability Summary");
    lines.push("");
    lines.push(
      `Using a boundary-aware criterion, we count a source finding as involving indirect calls when the source function is itself a callback or registration body, or when a callback/registration mechanism appears within ${indirect.ancestor_depth_bound} caller levels above it.`,
    );
    lines.push("");
    lines.push(
      `Under this criterion, ${indirect.indirect_findings} of ${indirect.total_findings} source findings and ${indirect.indirect_candidate_paths} of ${indirect.total_candidate_paths} bounded candidate taint paths involve indirect calls.`,
    );
    lines.push("");
  }
  lines.push("## Semantic Sink Groups");
  lines.push("");
  lines.push("These sink groups are chosen as semantic influence points: external data matters when it is directly incorporated into prompt-visible context, when it re-enters later reasoning as an observation, or when it changes agent execution control.");
  lines.push("");
  lines.push("| Semantic sink group | Meaning | Concrete sink ids | Findings | Categories |");
  lines.push("|---|---|---|---:|---|");
  for (const group of results.summary.semantic_sink_groups) {
    lines.push(
      `| ${group.display_name} | ${group.description} | ${group.sink_ids.join(", ")} | ${group.findings_count} | ${group.categories.join(", ")} |`,
    );
  }
  lines.push("");
  lines.push("## Category Summary");
  lines.push("");
  lines.push("| Category | Source findings | Modules | Semantic sink groups |");
  lines.push("|---|---:|---|---|");
  for (const category of results.summary.categories) {
    const semanticGroups =
      results.summary.category_to_semantic_sinks.find((item) => item.category === category.category)?.semantic_sink_groups || [];
    lines.push(
      `| ${category.category} | ${category.count} | ${category.modules.join(", ")} | ${semanticGroups.map((item) => item.display_name).join(", ")} |`,
    );
  }
  lines.push("");
  lines.push("## Module Summary");
  lines.push("");
  lines.push("| Module | Source findings | Categories |");
  lines.push("|---|---:|---|");
  for (const module of results.summary.modules) {
    lines.push(`| ${module.module} | ${module.count} | ${module.categories.join(", ")} |`);
  }
  lines.push("");
  lines.push("## Representative Findings");
  lines.push("");
  lines.push("This section lists up to ten findings per category and up to three sinks per finding.");
  lines.push("");

  const findingsByCategory = new Map();
  for (const finding of results.findings) {
    if (!findingsByCategory.has(finding.source_category)) findingsByCategory.set(finding.source_category, []);
    if (findingsByCategory.get(finding.source_category).length < 10) {
      findingsByCategory.get(finding.source_category).push(finding);
    }
  }

  for (const category of results.summary.categories) {
    lines.push(`### ${category.category}`);
    lines.push("");
    const samples = findingsByCategory.get(category.category) || [];
    for (const finding of samples) {
      lines.push(`- \`${finding.file}\` :: \`${finding.function}\``);
      lines.push(`  Module: \`${finding.module}\``);
      for (const sink of finding.sinks.slice(0, 3)) {
        const pathText = sink.path.map((step) => `${step.file}#L${step.line}`).join(" -> ");
        const basis =
          sink.taint_basis === "entry_parameters"
            ? `entry params [${sink.parameter_indices.join(", ")}]`
            : sink.taint_basis === "returned_source_used_by_sink"
              ? "returned source value"
              : "direct source expressions";
        lines.push(`  To ${sink.semantic_sink_group_display_name} / \`${sink.sink}\` via ${basis}: \`${pathText}\``);
      }
    }
    lines.push("");
  }

  lines.push("## Limitations");
  lines.push("");
  lines.push("- This analysis is function-level and symbol-resolved where ts-morph can bind declarations locally.");
  lines.push("- Dynamic imports, reflection, runtime plugin loading, and framework callback registration can still cause false negatives.");
  lines.push("- Taint propagation is conservative and flow-insensitive across branches and loops, which can produce false positives.");
  lines.push("- The analysis measures static reachability. It does not assess exploitability.");
  lines.push("");

  fs.writeFileSync(REPORT_PATH, `${lines.join("\n")}\n`, "utf8");
}

async function main() {
  if (!isMainThread && workerData?.mode === "generate_findings") {
    const snapshot = JSON.parse(fs.readFileSync(workerData.snapshotPath, "utf8"));
    const analyzer = hydrateCompactAnalyzer(snapshot);
    const findings = generateFindingsForFunctionIds(analyzer, workerData.functionIds, {
      progressEvery: 4000,
      progressLabel: `Worker ${workerData.workerIndex}/${workerData.workerTotal}`,
    });
    parentPort.postMessage(findings);
    return;
  }
  if (!fs.existsSync(path.join(OPENCLAW_DIR, "src"))) {
    throw new Error("Missing openclaw/src. See README.md for the study revision.");
  }
  console.error("Starting taint result generation.");
  const results = await generateResults();
  console.error("Finished taint result generation.");
  writeOutputs(results);
  console.log("External input taint analysis generated:");
  console.log(`  - JSON: ${JSON_PATH}`);
  console.log(`  - Taint results doc: ${REPORT_PATH}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
