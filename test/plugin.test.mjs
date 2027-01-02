import assert from "node:assert/strict";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import plugin, { id, plugin as namedPlugin } from "../src/plugin.mjs";
import { SESSION_RULES, SUBAGENT_TOOL } from "../src/rules/sessions.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "..");

const PARENT_SESSION = "ses_parent_1";
const PARENT_ROLE = "coordinator";
const CHILD_ROLE = "developer";
const CHILD_SESSION = "ses_child_1";

function createFakeContext(directory) {
  const hooks = new Map();
  const disposed = [];
  const ctx = {
    ...(directory === undefined ? {} : { location: { directory } }),
    tool: {
      async hook(name, callback) {
        hooks.set(name, callback);
        return {
          async dispose() {
            disposed.push(name);
          },
        };
      },
    },
  };
  return { ctx, hooks, disposed };
}

async function withProject(config, callback) {
  const dir = await mkdtemp(join(tmpdir(), "opencode-guardrails-plugin-"));
  try {
    if (config !== undefined) {
      await mkdir(join(dir, ".opencode"), { recursive: true });
      const text = typeof config === "string" ? config : JSON.stringify(config);
      await writeFile(join(dir, ".opencode", "guardrails.json"), text);
    }
    return await callback(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function spawnBefore({
  id: callId = "call_spawn_1",
  sessionID = PARENT_SESSION,
  agent = PARENT_ROLE,
  inputAgent = CHILD_ROLE,
  childSessionID,
  prompt = "prompt with sensitive marker SECRET_PROMPT",
} = {}) {
  return {
    tool: SUBAGENT_TOOL,
    codemode: false,
    sessionID,
    agent,
    messageID: "msg_1",
    id: callId,
    input: {
      agent: inputAgent,
      description: "description",
      prompt,
      ...(childSessionID === undefined ? {} : { sessionID: childSessionID }),
    },
  };
}

function completedAfter(before, actualSessionID = CHILD_SESSION) {
  return {
    ...before,
    status: "completed",
    result: {
      output: { sessionID: actualSessionID, status: "running" },
      metadata: { sessionID: actualSessionID, status: "running" },
    },
  };
}

function continuationEvent(overrides = {}) {
  return spawnBefore({
    id: overrides.id ?? "call_continue_1",
    childSessionID: overrides.childSessionID ?? CHILD_SESSION,
    ...overrides,
  });
}

test("plugin exports the V2 id/plugin shape", () => {
  assert.equal(plugin.id, "opencode-guardrails");
  assert.equal(id, "opencode-guardrails");
  assert.equal(plugin, namedPlugin);
  assert.equal(typeof plugin.setup, "function");
});

test("setup fails with GUARDRAILS_ROOT_MISSING when the project root is unavailable", async () => {
  const missingRoot = [
    undefined,
    {},
    { location: {} },
    { location: { directory: "" } },
    { location: { directory: "   " } },
    { location: { directory: 42 } },
  ];
  for (const ctx of missingRoot) {
    await assert.rejects(
      () => plugin.setup(ctx),
      (error) => {
        assert.ok(error instanceof Error);
        assert.ok(error.message.startsWith("GUARDRAILS_ROOT_MISSING: "));
        return true;
      },
    );
  }
});

test("valid config registers both hooks and cleanup disposes them", async () => {
  await withProject({ version: 1 }, async (dir) => {
    const { ctx, hooks, disposed } = createFakeContext(dir);
    const cleanup = await plugin.setup(ctx);
    assert.deepEqual([...hooks.keys()].sort(), ["execute.after", "execute.before"]);
    assert.equal(typeof cleanup, "function");

    await cleanup();
    assert.deepEqual(disposed.sort(), ["execute.after", "execute.before"]);
    await cleanup();
    assert.deepEqual(disposed.sort(), ["execute.after", "execute.before"]);
  });
});

test("resolves the project root from a nested subdirectory and honors its config", async () => {
  await withProject({ version: 1, sessions: { maxContinuations: 3 } }, async (dir) => {
    const subdir = join(dir, "src", "nested");
    await mkdir(subdir, { recursive: true });

    const { ctx, hooks, disposed } = createFakeContext(subdir);
    const cleanup = await plugin.setup(ctx);
    try {
      assert.deepEqual([...hooks.keys()].sort(), ["execute.after", "execute.before"]);
      const before = hooks.get("execute.before");
      assert.doesNotThrow(() =>
        before({ tool: "read", input: { filePath: join(dir, "src", "private-data.jsx") } }),
      );
    } finally {
      await cleanup();
    }
    assert.deepEqual(disposed.sort(), ["execute.after", "execute.before"]);
  });
});

test("missing configuration degrades to built-in fallback guardrails instead of rejecting every call", async () => {
  await withProject(undefined, async (dir) => {
    await mkdir(join(dir, "sub"), { recursive: true });
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (...args) => warnings.push(args.map(String).join(" "));
    const { ctx, hooks } = createFakeContext(dir);
    let cleanup;
    try {
      cleanup = await plugin.setup(ctx);
      assert.deepEqual([...hooks.keys()].sort(), ["execute.after", "execute.before"]);
      const before = hooks.get("execute.before");
      // Repair work must stay possible with a broken configuration: rejecting
      // every call here once deadlocked submodule repair, because even
      // "git submodule ..." could not run anymore.
      assert.doesNotThrow(() =>
        before({ tool: "shell", input: { command: "git submodule status", workdir: dir } }),
      );
      // The fallback relaxes the absolute-workdir requirement so commands
      // stay runnable without it.
      assert.doesNotThrow(() => before({ tool: "shell", input: { command: "git submodule status" } }));
      assert.doesNotThrow(() => before({ tool: "shell", input: { command: "git status", workdir: "sub" } }));
      assert.doesNotThrow(() => before({ tool: "read", input: { filePath: join(dir, "README.md") } }));
      // Built-in protection still applies in the fallback.
      assert.throws(
        () => before({ tool: "read", input: { filePath: join(dir, ".env") } }),
        (error) => {
          assert.ok(error.message.startsWith("PRIVACY_PROTECTED_FILE: "));
          return true;
        },
      );
      assert.throws(
        () => before({ tool: "shell", input: { command: "curl http://127.0.0.1:9/health", workdir: dir } }),
        (error) => {
          assert.ok(error.message.startsWith("PRIVACY_LOCAL_HTTP: "));
          return true;
        },
      );
      assert.throws(
        () => before({ tool: "shell", input: { command: "eval echo hi", workdir: dir } }),
        (error) => {
          assert.ok(error.message.startsWith("SHELL_EVAL_FORBIDDEN: "));
          return true;
        },
      );
      // Exactly one warning per setup, naming the built-in fallback.
      assert.equal(warnings.length, 1);
      assert.ok(warnings[0].includes("GUARDRAILS_CONFIG_INVALID"));
      assert.ok(warnings[0].includes("built-in fallback"));
    } finally {
      console.warn = originalWarn;
      await cleanup?.();
    }
  });
});

test("invalid configuration degrades to built-in fallback guardrails without leaking values", async () => {
  const cases = [
    ["{ not json SECRET_JSON", []],
    [
      { version: 1, sessions: { maxContinuations: "SECRET_MAX" } },
      ["SECRET_MAX"],
    ],
    [
      { version: 1, extends: "SECRET_PRESET" },
      ["SECRET_PRESET"],
    ],
    [
      { version: 1, models: { enabled: true, bindings: [{ match: "sample-agent", allowedModels: ["m"], baseUrl: "SECRET_URL" }] } },
      ["SECRET_URL"],
    ],
    [
      // An ordinary secret-like unknown key must not reach the warning text
      // either (review regression F-02: schema-aware pointer sanitization).
      { version: 1, privacy: { GITHUB_TOKEN: "SECRET_TOKEN_VALUE" } },
      ["SECRET_TOKEN_VALUE", "GITHUB_TOKEN"],
    ],
    [
      // Unknown keys are arbitrary user input: the warning must report them
      // at the nearest safe parent and never echo the key or its control
      // characters (review regression F-02).
      { version: 1, sessions: { "SECRET_UNKNOWN_KEY\nEVIL": 1 } },
      ["SECRET_UNKNOWN_KEY", "EVIL"],
    ],
  ];

  for (const [config, secrets] of cases) {
    await withProject(config, async (dir) => {
      const warnings = [];
      const originalWarn = console.warn;
      console.warn = (...args) => warnings.push(args.map(String).join(" "));
      const { ctx, hooks } = createFakeContext(dir);
      let cleanup;
      try {
        cleanup = await plugin.setup(ctx);
        assert.deepEqual([...hooks.keys()].sort(), ["execute.after", "execute.before"]);
        const before = hooks.get("execute.before");
        const after = hooks.get("execute.after");
        // Benign calls pass: the plugin must not block the repair path.
        assert.doesNotThrow(() =>
          before({ tool: "shell", input: { command: "git status", workdir: dir } }),
        );
        assert.doesNotThrow(() => before({ tool: "read", input: { path: "/tmp/SECRET_PATH" } }));
        // Protection still applies, and errors never echo input values.
        assert.throws(
          () => before({ tool: "read", input: { filePath: join(dir, "SECRET_DIR", ".env") } }),
          (error) => {
            assert.ok(error.message.startsWith("PRIVACY_PROTECTED_FILE: "));
            for (const secret of [...secrets, "SECRET_PATH", "SECRET_DIR"]) {
              assert.ok(!error.message.includes(secret));
            }
            return true;
          },
        );
        assert.doesNotThrow(() => after({ tool: "shell", input: { command: "pwd" } }));
        // Exactly one warning per setup; it never echoes configuration
        // values, unknown keys, or control characters.
        assert.equal(warnings.length, 1);
        const warning = warnings[0];
        assert.ok(warning.includes("GUARDRAILS_CONFIG_INVALID"));
        assert.ok(warning.includes("built-in fallback"));
        for (const secret of secrets) {
          assert.ok(!warning.includes(secret));
        }
        assert.ok(!/[\u0000-\u001f\u007f]/.test(warning));
      } finally {
        console.warn = originalWarn;
        await cleanup?.();
      }
    });
  }
});

test("built-in fallback enforces confinement, session limits, and denied privileged routes", async () => {
  await withProject(undefined, async (dir) => {
    const { ctx, hooks } = createFakeContext(dir);
    const cleanup = await plugin.setup(ctx);
    try {
      const before = hooks.get("execute.before");
      const after = hooks.get("execute.after");
      // Confinement still applies: workdirs outside the project root are rejected.
      assert.throws(
        () => before({ tool: "shell", input: { command: "git status", workdir: "/tmp" } }),
        (error) => {
          assert.ok(error.message.startsWith("SHELL_WORKDIR_OUTSIDE_ROOT"));
          return true;
        },
      );
      // Restricted shell constructs stay forbidden.
      assert.throws(
        () => before({ tool: "shell", input: { command: "echo $(whoami)", workdir: dir } }),
        (error) => {
          assert.ok(error.message.startsWith("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN"));
          return true;
        },
      );
      assert.throws(
        () => before({ tool: "shell", input: { command: "git stash", workdir: dir } }),
        (error) => {
          assert.ok(error.message.startsWith("SHELL_GIT_STASH_FORBIDDEN"));
          return true;
        },
      );
      // No package manager is allowed in the fallback.
      assert.throws(
        () => before({ tool: "shell", input: { command: "npm test", workdir: dir } }),
        (error) => {
          assert.ok(error.message.startsWith("SHELL_PACKAGE_MANAGER_FORBIDDEN"));
          return true;
        },
      );
      // Broad searches from the project root stay blocked.
      assert.throws(
        () => before({ tool: "shell", input: { command: "grep -rn TODO .", workdir: dir } }),
        (error) => {
          assert.ok(error.message.startsWith("PRIVACY_BROAD_SEARCH"));
          return true;
        },
      );
      // Prompt-leak protection stays active for subagent prompts.
      assert.throws(
        () => before(spawnBefore({ prompt: "token 1234567890123456" })),
        (error) => {
          assert.ok(error.message.startsWith("PRIVACY_PROMPT_LEAK"));
          return true;
        },
      );
      // local_diagnosis and the specialist/browser routes stay denied while
      // the project's localAccess is unknown.
      assert.throws(
        () =>
          before({
            tool: "local_diagnosis",
            agent: "coordinator",
            input: { role: "log-analyst", question: "status?" },
          }),
        (error) => {
          assert.ok(error.message.startsWith("LOCAL_DIAGNOSIS_NOT_ALLOWED"));
          return true;
        },
      );
      assert.throws(
        () => before(spawnBefore({ inputAgent: "log-analyst", prompt: "plain prompt" })),
        (error) => {
          assert.ok(error.message.startsWith("LOCAL_ACCESS_AGENT_NOT_ALLOWED"));
          return true;
        },
      );
      assert.throws(
        () => before({ tool: "browser_snapshot", input: {} }),
        (error) => {
          assert.ok(error.message.startsWith("BROWSER_AGENT_NOT_ALLOWED"));
          return true;
        },
      );
      // Session continuation limits apply with the fallback default (1).
      const spawn = spawnBefore({ id: "call_fallback_spawn", prompt: "plain prompt" });
      before(spawn);
      after(completedAfter(spawn, CHILD_SESSION));
      const first = continuationEvent({ id: "call_fallback_first", prompt: "plain prompt" });
      before(first);
      after(completedAfter(first));
      const second = continuationEvent({ id: "call_fallback_second", prompt: "plain prompt" });
      assert.throws(
        () => before(second),
        (error) => {
          assert.ok(error.message.startsWith(SESSION_RULES.CONTINUATION_LIMIT));
          return true;
        },
      );
    } finally {
      await cleanup();
    }
  });
});

test("plugin enforces continuation bindings end to end and respects maxContinuations", async () => {
  await withProject({ version: 1, sessions: { maxContinuations: 2 } }, async (dir) => {
    const { ctx, hooks } = createFakeContext(dir);
    const cleanup = await plugin.setup(ctx);
    try {
      const before = hooks.get("execute.before");
      const after = hooks.get("execute.after");

      const spawn = spawnBefore({ id: "call_plugin_spawn" });
      before(spawn);
      after(completedAfter(spawn, CHILD_SESSION));

      const guessed = continuationEvent({
        id: "call_plugin_guessed",
        childSessionID: "ses_child_guess",
        prompt: "SECRET_PROMPT_GUESS",
      });
      assert.throws(
        () => before(guessed),
        (error) => {
          assert.ok(error.message.startsWith(`${SESSION_RULES.UNKNOWN_SESSION}: `));
          assert.ok(!error.message.includes("ses_child_guess"));
          assert.ok(!error.message.includes("SECRET_PROMPT_GUESS"));
          return true;
        },
      );

      const first = continuationEvent({ id: "call_plugin_first" });
      const second = continuationEvent({ id: "call_plugin_second" });
      const third = continuationEvent({ id: "call_plugin_third" });
      before(first);
      after(completedAfter(first));
      before(second);
      after(completedAfter(second));
      assert.throws(
        () => before(third),
        (error) => {
          assert.ok(error.message.startsWith(`${SESSION_RULES.CONTINUATION_LIMIT}: `));
          return true;
        },
      );

      assert.doesNotThrow(() => before(spawnBefore({ id: "call_plugin_restart" })));
    } finally {
      await cleanup();
    }

    assert.throws(
      () => hooks.get("execute.before")(continuationEvent()),
      (error) => {
        assert.ok(error.message.startsWith(`${SESSION_RULES.UNKNOWN_SESSION}: `));
        return true;
      },
    );
  });
});

test("disabled sessions and models groups are not enforced by the plugin", async () => {
  await withProject(
    {
      version: 1,
      sessions: { enabled: false },
      models: { enabled: false, bindings: [{ match: "sample-agent", allowedModels: ["allowed"], baseUrl: "https://models.example.invalid/route" }] },
    },
    async (dir) => {
      const { ctx, hooks } = createFakeContext(dir);
      const cleanup = await plugin.setup(ctx);
      try {
        const before = hooks.get("execute.before");
        const after = hooks.get("execute.after");
        assert.doesNotThrow(() =>
          before({
            tool: "subagent",
            sessionID: PARENT_SESSION,
            agent: PARENT_ROLE,
            id: "call_disabled_models",
            input: { agent: "sample-agent", model: "SECRET_FORBIDDEN_MODEL" },
          }),
        );
        assert.doesNotThrow(() =>
          before(
            continuationEvent({
              id: "call_disabled_sessions",
              childSessionID: "ses_never_bound",
            }),
          ),
        );
        assert.doesNotThrow(() => after({ tool: "subagent" }));
      } finally {
        await cleanup();
      }
    },
  );
});

test("enabled models binding is enforced through the plugin without leaking model values", async () => {
  await withProject(
    {
      version: 1,
      models: {
        enabled: true,
        bindings: [
          {
            match: "sample-agent",
            allowedModels: ["example-provider/example-model"],
            baseUrl: "https://models.example.invalid/route",
          },
        ],
      },
    },
    async (dir) => {
      const { ctx, hooks } = createFakeContext(dir);
      const cleanup = await plugin.setup(ctx);
      try {
        const before = hooks.get("execute.before");
        assert.throws(
          () =>
            before({
              tool: "subagent",
              sessionID: PARENT_SESSION,
              agent: PARENT_ROLE,
              id: "call_model_forbidden",
              input: { agent: "sample-agent", model: "SECRET_FORBIDDEN_MODEL", prompt: "SECRET_PROMPT" },
            }),
          (error) => {
            assert.ok(error.message.startsWith("PRIVACY_MODEL_BINDING: "));
            assert.ok(!error.message.includes("SECRET_FORBIDDEN_MODEL"));
            assert.ok(!error.message.includes("SECRET_PROMPT"));
            return true;
          },
        );
        assert.doesNotThrow(() =>
          before({
            tool: "subagent",
            sessionID: PARENT_SESSION,
            agent: PARENT_ROLE,
            id: "call_model_allowed",
            input: { agent: "sample-agent", model: "example-provider/example-model" },
          }),
        );
      } finally {
        await cleanup();
      }
    },
  );
});

async function createStubbedPlugin() {
  const codeDir = await mkdtemp(join(tmpdir(), "opencode-guardrails-code-"));
  await cp(join(REPO_ROOT, "src"), join(codeDir, "src"), { recursive: true });
  await writeFile(
    join(codeDir, "src", "rules", "privacy.mjs"),
    [
      "export function checkPrivacy(...args) {",
      "  const state = globalThis.__guardrailsStub;",
      '  state.calls.push({ fn: "privacy", args });',
      '  if (state.privacyRule?.(...args)) throw new Error("PRIVACY_RULE_BLOCKED");',
      "  return undefined;",
      "}",
    ].join("\n"),
  );
  await writeFile(
    join(codeDir, "src", "rules", "shell.mjs"),
    [
      "export function checkShell(...args) {",
      "  const state = globalThis.__guardrailsStub;",
      '  state.calls.push({ fn: "shell", args });',
      '  if (state.shellRule?.(...args)) throw new Error("SHELL_RULE_BLOCKED");',
      "}",
    ].join("\n"),
  );
  const moduleUrl = `${pathToFileURL(join(codeDir, "src", "plugin.mjs")).href}?test=${Date.now()}-${Math.random()}`;
  const stubbedPlugin = (await import(moduleUrl)).default;
  return { codeDir, stubbedPlugin };
}

test("plugin invokes privacy for every tool and shell only for shell with root and config", async () => {
  const { codeDir, stubbedPlugin } = await createStubbedPlugin();
  try {
    await withProject({ version: 1 }, async (dir) => {
      const { ctx, hooks } = createFakeContext(dir);
      await stubbedPlugin.setup(ctx);
      const before = hooks.get("execute.before");
      const state = { calls: [] };
      globalThis.__guardrailsStub = state;

      const readInput = { path: "/tmp/example" };
      before({ tool: "read", input: readInput });
      assert.equal(state.calls.length, 1);
      assert.equal(state.calls[0].fn, "privacy");
      assert.equal(state.calls[0].args[0], "read");
      assert.equal(state.calls[0].args[1], readInput);
      assert.equal(state.calls[0].args[2], dir);
      assert.equal(state.calls[0].args[3].sessions.enabled, true);

      state.calls.length = 0;
      const shellInput = { command: "pwd", workdir: "/tmp/example" };
      before({ tool: "shell", input: shellInput });
      assert.deepEqual(state.calls.map((call) => call.fn), ["privacy", "shell"]);
      assert.equal(state.calls[0].args[0], "shell");
      assert.equal(state.calls[1].args[0], shellInput);
      assert.equal(state.calls[1].args[1], dir);
      assert.equal(state.calls[1].args[2].shell.enabled, true);
    });
  } finally {
    delete globalThis.__guardrailsStub;
    await rm(codeDir, { recursive: true, force: true });
  }
});

test("plugin honors disabled privacy and shell groups", async () => {
  const { codeDir, stubbedPlugin } = await createStubbedPlugin();
  try {
    await withProject({ version: 1 }, async (dir) => {
      const state = { calls: [] };
      globalThis.__guardrailsStub = state;

      const privacyOff = createFakeContext(dir);
      await writeFile(
        join(dir, ".opencode", "guardrails.json"),
        JSON.stringify({ version: 1, privacy: { enabled: false } }),
      );
      await stubbedPlugin.setup(privacyOff.ctx);
      privacyOff.hooks.get("execute.before")({ tool: "shell", input: { command: "SECRET_SHELL" } });
      assert.deepEqual(state.calls.map((call) => call.fn), ["shell"]);

      state.calls.length = 0;
      const shellOff = createFakeContext(dir);
      await writeFile(
        join(dir, ".opencode", "guardrails.json"),
        JSON.stringify({ version: 1, shell: { enabled: false } }),
      );
      await stubbedPlugin.setup(shellOff.ctx);
      shellOff.hooks.get("execute.before")({ tool: "shell", input: { command: "SECRET_SHELL" } });
      assert.deepEqual(state.calls.map((call) => call.fn), ["privacy"]);

      state.calls.length = 0;
      const bothOff = createFakeContext(dir);
      await writeFile(
        join(dir, ".opencode", "guardrails.json"),
        JSON.stringify({ version: 1, privacy: { enabled: false }, shell: { enabled: false } }),
      );
      await stubbedPlugin.setup(bothOff.ctx);
      bothOff.hooks.get("execute.before")({ tool: "shell", input: { command: "SECRET_SHELL" } });
      assert.deepEqual(state.calls, []);
    });
  } finally {
    delete globalThis.__guardrailsStub;
    await rm(codeDir, { recursive: true, force: true });
  }
});

test("plugin propagates rule rejections without echoing input values", async () => {
  const { codeDir, stubbedPlugin } = await createStubbedPlugin();
  try {
    await withProject({ version: 1 }, async (dir) => {
      const { ctx, hooks } = createFakeContext(dir);
      await stubbedPlugin.setup(ctx);
      const before = hooks.get("execute.before");
      globalThis.__guardrailsStub = {
        calls: [],
        privacyRule: (tool, input) =>
          tool === "read" && input.path.includes("SECRET_PATH"),
        shellRule: (input) => input.command.includes("SECRET_COMMAND"),
      };

      assert.throws(
        () =>
          before({
            tool: "read",
            input: { path: "/secret/SECRET_PATH" },
          }),
        (error) => {
          assert.equal(error.message, "PRIVACY_RULE_BLOCKED");
          assert.ok(!error.message.includes("SECRET_PATH"));
          return true;
        },
      );
      assert.throws(
        () =>
          before({
            tool: "shell",
            input: { command: "echo SECRET_COMMAND", workdir: "/tmp" },
          }),
        (error) => {
          assert.equal(error.message, "SHELL_RULE_BLOCKED");
          assert.ok(!error.message.includes("SECRET_COMMAND"));
          return true;
        },
      );
    });
  } finally {
    delete globalThis.__guardrailsStub;
    await rm(codeDir, { recursive: true, force: true });
  }
});
