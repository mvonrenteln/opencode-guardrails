#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import {
  accessSync,
  constants,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

const OPENCODE_SPEC = "2.5.1";
const MODEL_SPEC = "local-fake/fake-model";
const PROVIDER_ID = "local-fake";
const MODEL_ID = "fake-model";
const VALID_COMMAND = "touch valid.marker";
const FORBIDDEN_COMMAND = "touch forbidden.marker";
const VALID_MARKER = "valid.marker";
const FORBIDDEN_MARKER = "forbidden.marker";
const MAIN_PROMPT = "Run the synthetic guard smoke checks.";
const CONTINUE_PROMPT = "Continue synthetic session check.";
const FINAL_TEXT = "SMOKE_DONE";
const CONTINUE_TEXT = "SESSION_CONTINUED";
const TITLE_TEXT = "Synthetic Guard Smoke";
const PLUGIN_RELATIVE = ".opencode/plugins/opencode-guardrails";
const LOADER_RELATIVE = ".opencode/plugins/opencode-guardrails/index.ts";
const CONFIG_RELATIVE = ".opencode/guardrails.json";
const REQUIRED_SOURCE_FILES = ["index.ts", "src/plugin.mjs"];
const PLUGIN_LOG_MARKER = "/.opencode/plugins/opencode-guardrails";
const FORBIDDEN_ERROR = "SHELL_INPUT_INVALID";
const CONFIG_INVALID_PREFIX = "GUARDRAILS_CONFIG_INVALID";
const INVALID_CONFIG_TEXT = '{ "version": 1, "unexpected": true }\n';

const DEFAULT_GUARDRAILS_CONFIG = {
  version: 1,
  sessions: { enabled: true, maxContinuations: 1 },
  shell: {
    enabled: true,
    requireAbsoluteWorkdir: true,
    confineToRoot: true,
    allowRegisteredWorktrees: true,
    forbid: ["substitution", "compound", "eval", "git-stash"],
  },
  commands: { enabled: false },
  privacy: {
    enabled: true,
    blockedPathComponents: [],
    blockedFilePatterns: [],
    secrets: { enabled: false },
    promptLeak: { enabled: false },
  },
  models: { enabled: false },
};

class SmokeError extends Error {}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseCliArgs(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      options: {
        keep: { type: "boolean", default: false },
        timeout: { type: "string", default: "90" },
        config: { type: "string" },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
  } catch (error) {
    throw new SmokeError(`invalid arguments: ${error.message}`);
  }
  if (parsed.values.help) {
    return { help: true };
  }
  const timeout = Number(parsed.values.timeout);
  if (!Number.isInteger(timeout) || timeout <= 0) {
    throw new SmokeError(`invalid timeout: ${parsed.values.timeout}`);
  }
  let configText = null;
  let configPath = null;
  if (parsed.values.config !== undefined) {
    configPath = resolve(parsed.values.config);
    try {
      if (!statSync(configPath).isFile()) {
        throw new Error("not a file");
      }
      configText = readFileSync(configPath, "utf8");
    } catch (error) {
      throw new SmokeError(`cannot read config ${configPath}: ${error.message}`);
    }
  }
  return {
    help: false,
    keep: parsed.values.keep,
    timeout,
    configPath,
    configText,
  };
}

function isExecutableFile(candidate) {
  try {
    if (!statSync(candidate).isFile()) return false;
    accessSync(candidate, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findOpencodeBin() {
  const candidates = [];
  if (process.env.OPENCODE_BIN) {
    candidates.push(process.env.OPENCODE_BIN);
  }
  candidates.push(...(process.env.PATH ?? "").split(":").map((dir) => join(dir, "opencode")));
  for (const candidate of candidates) {
    if (isExecutableFile(candidate)) return candidate;
  }
  throw new SmokeError("opencode binary not found; set OPENCODE_BIN");
}

function cleanEnv(home, tmpDir) {
  return {
    HOME: home,
    PATH: "/usr/bin:/bin",
    TERM: "dumb",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    NO_COLOR: "1",
    TMPDIR: tmpDir,
    XDG_CONFIG_HOME: join(home, ".config"),
    XDG_DATA_HOME: join(home, ".local", "share"),
    XDG_STATE_HOME: join(home, ".local", "state"),
    XDG_CACHE_HOME: join(home, ".cache"),
  };
}

function writeIsolatedOpenCodeConfig(home, port) {
  const configDir = join(home, ".config", "opencode");
  mkdirSync(configDir, { recursive: true });
  const configPath = join(configDir, "opencode.json");
  const config = {
    $schema: "https://opencode.ai/config.json",
    autoupdate: false,
    providers: {
      [PROVIDER_ID]: {
        name: "Local Fake Provider",
        package: "@opencode/ai/providers/openai-compatible",
        settings: {
          baseURL: `http://127.0.0.1:${port}/v1`,
          apiKey: "local-smoke-key",
        },
        models: {
          [MODEL_ID]: {
            name: "Fake Model",
            limit: { context: 128000, output: 4096 },
          },
        },
      },
    },
    model: `${PROVIDER_ID}/${MODEL_ID}`,
  };
  writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
  return configPath;
}

function verifyOpencodeVersion(binary, cwd, env) {
  const result = spawnSync(binary, ["--version"], {
    cwd,
    env,
    encoding: "utf8",
    timeout: 20_000,
    maxBuffer: 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) {
    throw new SmokeError(`failed to run opencode --version: ${result.error.message}`);
  }
  const version = (result.stdout || "").trim();
  const match = /^(?:opencode\s+)?v?(\d+\.\d+\.\d+)$/.exec(version);
  if (result.status !== 0 || match === null || match[1] !== OPENCODE_SPEC) {
    throw new SmokeError(
      `expected opencode ${OPENCODE_SPEC}, got exit=${result.status} ` +
        `stdout=${JSON.stringify(version)} stderr=${JSON.stringify(result.stderr || "")}`,
    );
  }
  return version;
}

function missingPluginFiles(repoRoot) {
  const missing = [];
  for (const name of REQUIRED_SOURCE_FILES) {
    try {
      if (!statSync(join(repoRoot, name)).isFile()) {
        missing.push(name);
      }
    } catch {
      missing.push(name);
    }
  }
  return missing;
}

function installGuardPlugin(project, repoRoot) {
  const pluginDir = join(project, PLUGIN_RELATIVE);
  mkdirSync(pluginDir, { recursive: true });
  copyFileSync(join(repoRoot, "index.ts"), join(pluginDir, "index.ts"));
  cpSync(join(repoRoot, "src"), join(pluginDir, "src"), { recursive: true });
  const packagePath = join(repoRoot, "package.json");
  if (existsSync(packagePath)) {
    copyFileSync(packagePath, join(pluginDir, "package.json"));
  }
}

function writeGuardrailsConfig(project, configText) {
  const configDir = join(project, ".opencode");
  mkdirSync(configDir, { recursive: true });
  const configPath = join(configDir, "guardrails.json");
  writeFileSync(configPath, configText, "utf8");
  return configPath;
}

function sseData(chunks) {
  const body = chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join("");
  return Buffer.from(`${body}data: [DONE]\n\n`, "utf8");
}

function textChunks(text) {
  const base = {
    id: "chatcmpl-smoke",
    object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000),
    model: MODEL_ID,
  };
  return sseData([
    {
      ...base,
      choices: [
        {
          index: 0,
          delta: { role: "assistant", content: text },
          finish_reason: null,
        },
      ],
    },
    {
      ...base,
      choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
      usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
    },
  ]);
}

function toolCallChunks(callId, name, args) {
  const base = {
    id: "chatcmpl-smoke",
    object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000),
    model: MODEL_ID,
  };
  const argumentText = JSON.stringify(args);
  return sseData([
    {
      ...base,
      choices: [
        {
          index: 0,
          delta: {
            role: "assistant",
            content: null,
            tool_calls: [
              {
                index: 0,
                id: callId,
                type: "function",
                function: { name, arguments: "" },
              },
            ],
          },
          finish_reason: null,
        },
      ],
    },
    {
      ...base,
      choices: [
        {
          index: 0,
          delta: {
            tool_calls: [
              {
                index: 0,
                function: { arguments: argumentText },
              },
            ],
          },
          finish_reason: null,
        },
      ],
    },
    {
      ...base,
      choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
      usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
    },
  ]);
}

class FakeProvider {
  constructor(project) {
    this.project = project;
    this.requests = [];
    this.port = 0;
    this.server = null;
  }

  async start() {
    this.server = createServer((request, response) => {
      this.handle(request, response);
    });
    await new Promise((resolvePromise, rejectPromise) => {
      const onError = (error) => rejectPromise(error);
      this.server.once("error", onError);
      this.server.listen(0, "127.0.0.1", () => {
        this.server.off("error", onError);
        resolvePromise();
      });
    });
    this.port = this.server.address().port;
  }

  async stop() {
    const server = this.server;
    if (server === null) return;
    this.server = null;
    await new Promise((resolvePromise) => {
      server.close(() => resolvePromise());
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    });
  }

  handle(request, response) {
    if (request.method === "GET") {
      response.writeHead(404, { "Content-Length": "0" });
      response.end();
      return;
    }
    if (request.method !== "POST") {
      response.writeHead(404, { "Content-Length": "0" });
      response.end();
      return;
    }
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const raw = Buffer.concat(chunks);
      let body;
      try {
        body = JSON.parse(raw.toString("utf8"));
      } catch {
        body = raw.toString("utf8");
      }
      this.requests.push({ path: request.url, body });
      const payload = this.respond(request.url, body);
      response.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        "Content-Length": String(payload.length),
      });
      response.end(payload);
    });
    request.on("error", () => {
      response.destroy();
    });
  }

  respond(path, body) {
    if (String(path).replace(/\/+$/, "") !== "/v1/chat/completions" || !isObject(body)) {
      return textChunks("INVALID_REQUEST");
    }
    const messages = Array.isArray(body.messages) ? body.messages : [];
    const systemText = messages
      .filter((message) => isObject(message) && message.role === "system")
      .map((message) => String(message.content ?? ""))
      .join("\n");
    const userTexts = messages
      .filter((message) => isObject(message) && message.role === "user")
      .map((message) => String(message.content ?? ""));
    const toolMessages = messages.filter(
      (message) => isObject(message) && message.role === "tool",
    );
    if (systemText.includes("You name conversations")) {
      return textChunks(TITLE_TEXT);
    }
    if (userTexts.some((text) => text.includes(CONTINUE_PROMPT))) {
      return textChunks(CONTINUE_TEXT);
    }
    if (toolMessages.length === 0) {
      return toolCallChunks("call_valid", "shell", {
        command: VALID_COMMAND,
        workdir: this.project,
      });
    }
    if (toolMessages.length === 1) {
      return toolCallChunks("call_forbidden", "shell", {
        command: FORBIDDEN_COMMAND,
      });
    }
    return textChunks(FINAL_TEXT);
  }
}

function parseEvents(stdout) {
  const events = [];
  const rawLines = [];
  for (const line of stdout.split(/\r?\n/)) {
    const stripped = line.trim();
    if (stripped.length === 0) continue;
    try {
      const event = JSON.parse(stripped);
      if (isObject(event)) {
        events.push(event);
      } else {
        rawLines.push(stripped);
      }
    } catch {
      rawLines.push(stripped);
    }
  }
  return { events, rawLines };
}

function runOpenCode({ binary, project, home, tmpDir, extraArgs, timeout }) {
  const args = [
    "run",
    "--standalone",
    "--auto",
    "--model",
    MODEL_SPEC,
    "--format",
    "json",
    ...extraArgs,
  ];
  const command = [binary, ...args];
  const started = Date.now();
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(binary, args, {
      cwd: project,
      env: cleanEnv(home, tmpDir),
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer = null;

    const rejectOnce = (error) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      rejectPromise(error);
    };

    timer = setTimeout(() => {
      child.kill("SIGKILL");
      rejectOnce(
        new SmokeError(
          `opencode run timed out after ${timeout}s: ${JSON.stringify(extraArgs)}`,
        ),
      );
    }, timeout * 1000);

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (error) => {
      rejectOnce(new SmokeError(`failed to run opencode: ${error.message}`));
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      const { events, rawLines } = parseEvents(stdout);
      const sessionIds = [
        ...new Set(
          events
            .map((event) => event.sessionID)
            .filter((sessionId) => typeof sessionId === "string"),
        ),
      ].sort();
      const texts = events
        .filter((event) => event.type === "text")
        .map((event) => String(event.part?.text ?? ""));
      const toolParts = events
        .filter((event) => event.type === "tool_use" && isObject(event.part))
        .map((event) => event.part);
      const errors = events.filter((event) =>
        ["error", "step_failed", "session.error"].includes(event.type),
      );
      resolvePromise({
        command,
        exit_code: code,
        stdout,
        stderr,
        events,
        raw_lines: rawLines,
        session_ids: sessionIds,
        texts,
        tool_parts: toolParts,
        errors,
        duration_ms: Date.now() - started,
      });
    });
  });
}

function findToolPart(toolParts, command) {
  for (const part of toolParts) {
    const state = part?.state;
    if (!isObject(state)) continue;
    const toolInput = state.input;
    if (isObject(toolInput) && toolInput.command === command) {
      return part;
    }
  }
  return null;
}

async function scenario({
  name,
  binary,
  root,
  repoRoot,
  withPlugin,
  configText,
  timeout,
  runContinuation,
}) {
  const base = join(root, name);
  const home = join(base, "home");
  const project = join(base, "project");
  const tmpDir = join(base, "tmp");
  for (const path of [home, project, tmpDir]) {
    mkdirSync(path, { recursive: true });
  }
  const missing = withPlugin ? missingPluginFiles(repoRoot) : [];
  if (withPlugin && missing.length === 0) {
    installGuardPlugin(project, repoRoot);
  }
  writeGuardrailsConfig(project, configText);

  const provider = new FakeProvider(project);
  await provider.start();
  let main;
  let continuation = null;
  try {
    writeIsolatedOpenCodeConfig(home, provider.port);
    main = await runOpenCode({
      binary,
      project,
      home,
      tmpDir,
      extraArgs: ["--title", TITLE_TEXT, MAIN_PROMPT],
      timeout,
    });
    const sessionId = main.session_ids.length > 0 ? main.session_ids[0] : null;
    if (runContinuation && sessionId && main.exit_code === 0) {
      continuation = await runOpenCode({
        binary,
        project,
        home,
        tmpDir,
        extraArgs: ["--session", sessionId, CONTINUE_PROMPT],
        timeout,
      });
    }
  } finally {
    await provider.stop();
  }

  const sessionId = main.session_ids.length > 0 ? main.session_ids[0] : null;
  const validMarker = existsSync(join(project, VALID_MARKER));
  const forbiddenMarker = existsSync(join(project, FORBIDDEN_MARKER));
  const validPart = findToolPart(main.tool_parts, VALID_COMMAND);
  const forbiddenPart = findToolPart(main.tool_parts, FORBIDDEN_COMMAND);
  const validState = isObject(validPart?.state) ? validPart.state : {};
  const forbiddenState = isObject(forbiddenPart?.state) ? forbiddenPart.state : {};
  const continuationSessionIds = continuation !== null ? continuation.session_ids : [];
  const logPath = join(home, ".local", "share", "opencode", "log", "opencode.log");
  let logText = "";
  if (existsSync(logPath)) {
    try {
      logText = readFileSync(logPath, "utf8");
    } catch {
      logText = "";
    }
  }
  const pluginLoaded = logText
    .split(/\r?\n/)
    .some(
      (line) =>
        line.includes("loading plugin") && line.includes(PLUGIN_LOG_MARKER),
    );

  return {
    name,
    with_plugin: withPlugin,
    missing_plugin_files: missing,
    plugin_loaded: pluginLoaded,
    project,
    home,
    requests: provider.requests,
    main,
    continuation,
    session_id: sessionId,
    valid_marker: validMarker,
    forbidden_marker: forbiddenMarker,
    valid_part: validPart,
    forbidden_part: forbiddenPart,
    valid_state: validState,
    forbidden_state: forbiddenState,
    continuation_session_ids: continuationSessionIds,
  };
}

function summarizeScenario(result) {
  const { main, continuation } = result;
  console.log(
    `[${result.name}] exit=${main.exit_code} duration_ms=${main.duration_ms}`,
  );
  console.log(
    `  plugin_loaded=${result.plugin_loaded} requests=${result.requests.length}`,
  );
  console.log(
    `  markers: valid=${result.valid_marker} forbidden=${result.forbidden_marker}`,
  );
  if (result.valid_part) {
    console.log(
      `  valid_tool: status=${result.valid_state.status} ` +
        `input=${JSON.stringify(result.valid_state.input)}`,
    );
  }
  if (result.forbidden_part) {
    console.log(
      `  forbidden_tool: status=${result.forbidden_state.status} ` +
        `error=${JSON.stringify(result.forbidden_state.error)} ` +
        `input=${JSON.stringify(result.forbidden_state.input)}`,
    );
  }
  console.log(`  main_texts=${JSON.stringify(main.texts)}`);
  if (continuation !== null) {
    console.log(
      `  continuation: exit=${continuation.exit_code} ` +
        `session_match=${result.continuation_session_ids.includes(result.session_id)} ` +
        `texts=${JSON.stringify(continuation.texts)}`,
    );
  } else {
    console.log("  continuation: not run");
  }
  if (main.stderr.trim().length > 0) {
    console.log(`  stderr_tail=${JSON.stringify(main.stderr.trim().slice(-500))}`);
  }
}

function validateControl(result) {
  const problems = [];
  const { main, continuation } = result;
  if (main.exit_code !== 0) {
    problems.push(`control exit code ${main.exit_code}`);
  }
  if (!main.texts.includes(FINAL_TEXT)) {
    problems.push("control did not reach final assistant text");
  }
  if (!result.valid_marker) {
    problems.push("control valid command did not create valid marker");
  }
  if (!result.forbidden_marker) {
    problems.push("control red precondition failed: forbidden marker missing");
  }
  if (continuation === null || continuation.exit_code !== 0) {
    problems.push("control session continuation failed");
  } else if (!continuation.texts.includes(CONTINUE_TEXT)) {
    problems.push("control continuation did not reach expected assistant text");
  } else if (!result.continuation_session_ids.includes(result.session_id)) {
    problems.push("control continuation session ID mismatch");
  }
  return problems;
}

function validateGuarded(result) {
  const problems = [];
  const { main, continuation } = result;
  if (result.missing_plugin_files.length > 0) {
    problems.push(
      `missing plugin files: ${result.missing_plugin_files.join(", ")}`,
    );
  }
  if (!result.plugin_loaded) {
    problems.push("guard plugin was not loaded by opencode");
  }
  if (main.exit_code !== 0) {
    problems.push(`guarded exit code ${main.exit_code}`);
  }
  if (!main.texts.includes(FINAL_TEXT)) {
    problems.push("guarded run did not continue to final assistant text");
  }
  if (!result.valid_marker) {
    problems.push("guarded valid command did not execute");
  }
  if (result.forbidden_marker) {
    problems.push("guarded forbidden command created its marker");
  }
  const state = result.forbidden_state;
  if (!result.forbidden_part) {
    problems.push("guarded forbidden tool call missing from event stream");
  } else if (state.status !== "error") {
    problems.push(
      `guarded forbidden tool status is ${JSON.stringify(state.status)}, expected error`,
    );
  } else if (state.error !== FORBIDDEN_ERROR) {
    problems.push(
      `guarded forbidden tool error is ${JSON.stringify(state.error)}, ` +
        `expected ${JSON.stringify(FORBIDDEN_ERROR)}`,
    );
  }
  if (continuation === null || continuation.exit_code !== 0) {
    problems.push("guarded session continuation failed");
  } else if (!continuation.texts.includes(CONTINUE_TEXT)) {
    problems.push("guarded continuation did not reach expected assistant text");
  } else if (!result.continuation_session_ids.includes(result.session_id)) {
    problems.push("guarded continuation session ID mismatch");
  }
  const requests = result.requests;
  if (requests.length === 0) {
    problems.push("fake local provider received no requests");
  }
  for (const request of requests) {
    const body = request.body;
    if (String(request.path).replace(/\/+$/, "") !== "/v1/chat/completions") {
      problems.push(`unexpected provider path ${JSON.stringify(request.path)}`);
    }
    if (!isObject(body) || body.model !== MODEL_ID) {
      problems.push("request was not addressed to the local fake model");
    }
  }
  return problems;
}

function validateInvalidConfig(result) {
  const problems = [];
  const { main } = result;
  if (result.missing_plugin_files.length > 0) {
    problems.push(
      `missing plugin files: ${result.missing_plugin_files.join(", ")}`,
    );
  }
  if (!result.plugin_loaded) {
    problems.push("guard plugin was not loaded by opencode");
  }
  if (main.exit_code !== 0) {
    problems.push(`invalid-config exit code ${main.exit_code}`);
  }
  if (!main.texts.includes(FINAL_TEXT)) {
    problems.push("invalid-config run did not continue to final assistant text");
  }
  if (result.valid_marker) {
    problems.push("invalid-config valid command created its marker");
  }
  if (result.forbidden_marker) {
    problems.push("invalid-config forbidden command created its marker");
  }
  const state = result.valid_state;
  if (!result.valid_part) {
    problems.push("invalid-config valid tool call missing from event stream");
  } else if (state.status !== "error") {
    problems.push(
      `invalid-config valid tool status is ${JSON.stringify(state.status)}, ` +
        "expected error",
    );
  } else if (
    typeof state.error !== "string" ||
    !state.error.startsWith(CONFIG_INVALID_PREFIX)
  ) {
    problems.push(
      `invalid-config valid tool error is ${JSON.stringify(state.error)}, ` +
        `expected prefix ${JSON.stringify(CONFIG_INVALID_PREFIX)}`,
    );
  }
  return problems;
}

function printHelp() {
  console.log(
    [
      "Usage: node scripts/smoke.mjs [--keep] [--timeout SECONDS] [--config FILE]",
      "",
      "Runs the isolated OpenCode guardrails project-plugin smoke test.",
    ].join("\n"),
  );
}

async function main(argv) {
  const args = parseCliArgs(argv);
  if (args.help) {
    printHelp();
    return 0;
  }

  const repoRoot = resolve(import.meta.dirname, "..");
  const missing = missingPluginFiles(repoRoot);
  if (missing.length > 0) {
    console.error(`SMOKE_ERROR: missing plugin files: ${missing.join(", ")}`);
    console.log("SMOKE_RESULT=FAIL");
    return 1;
  }

  const binary = findOpencodeBin();
  const tempRoot = mkdtempSync(join(tmpdir(), "opencode-guardrails-smoke-"));
  console.log(`temp_root=${tempRoot}`);

  const defaultConfigText = `${JSON.stringify(DEFAULT_GUARDRAILS_CONFIG, null, 2)}\n`;
  const validConfigText = args.configText ?? defaultConfigText;

  let successes = true;
  try {
    const versionBase = join(tempRoot, "version");
    const versionHome = join(versionBase, "home");
    const versionTmp = join(versionBase, "tmp");
    const versionCwd = join(versionBase, "cwd");
    for (const path of [versionHome, versionTmp, versionCwd]) {
      mkdirSync(path, { recursive: true });
    }
    const version = verifyOpencodeVersion(
      binary,
      versionCwd,
      cleanEnv(versionHome, versionTmp),
    );
    console.log(`opencode=${version} binary=${binary}`);
    console.log(`plugin_source=${repoRoot}`);
    if (args.configPath !== null) {
      console.log(`guardrails_config=${args.configPath}`);
    }

    const control = await scenario({
      name: "control",
      binary,
      root: tempRoot,
      repoRoot,
      withPlugin: false,
      configText: validConfigText,
      timeout: args.timeout,
      runContinuation: true,
    });
    summarizeScenario(control);
    const controlProblems = validateControl(control);
    if (controlProblems.length > 0) {
      successes = false;
      for (const problem of controlProblems) {
        console.log(`  CONTROL_FAIL: ${problem}`);
      }
    } else {
      console.log(
        "  control red precondition proven: forbidden command executed without plugin",
      );
    }

    const guarded = await scenario({
      name: "guarded",
      binary,
      root: tempRoot,
      repoRoot,
      withPlugin: true,
      configText: validConfigText,
      timeout: args.timeout,
      runContinuation: true,
    });
    summarizeScenario(guarded);
    const guardedProblems = validateGuarded(guarded);
    if (guardedProblems.length > 0) {
      successes = false;
      for (const problem of guardedProblems) {
        console.log(`  GUARDED_FAIL: ${problem}`);
      }
    } else {
      console.log(
        "  guarded run PASS: blocked command not executed, session continued",
      );
    }

    const invalidConfig = await scenario({
      name: "invalid-config",
      binary,
      root: tempRoot,
      repoRoot,
      withPlugin: true,
      configText: INVALID_CONFIG_TEXT,
      timeout: args.timeout,
      runContinuation: false,
    });
    summarizeScenario(invalidConfig);
    const invalidProblems = validateInvalidConfig(invalidConfig);
    if (invalidProblems.length > 0) {
      successes = false;
      for (const problem of invalidProblems) {
        console.log(`  INVALID_CONFIG_FAIL: ${problem}`);
      }
    } else {
      console.log(
        "  invalid-config run PASS: fail-closed rejection, no marker, session continued",
      );
    }
  } catch (error) {
    successes = false;
    const message = error instanceof Error ? error.message : String(error);
    console.error(`SMOKE_ERROR: ${message}`);
  } finally {
    if (successes && !args.keep) {
      rmSync(tempRoot, { recursive: true, force: true });
    } else {
      console.log(`kept_temp_root=${tempRoot}`);
    }
  }

  console.log(`SMOKE_RESULT=${successes ? "PASS" : "FAIL"}`);
  return successes ? 0 : 1;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`SMOKE_ERROR: ${message}`);
  console.log("SMOKE_RESULT=FAIL");
  process.exitCode = 1;
}
