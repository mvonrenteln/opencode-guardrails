import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import plugin, { LOCAL_ACCESS_RULES, LOCAL_DIAGNOSIS_TOOL } from "../src/plugin.mjs";
import { BROWSER_RULES } from "../src/rules/browser.mjs";
import { PRIVACY_RULES } from "../src/rules/privacy.mjs";

const TEMP_ROOT = "/tmp/opencode";
const LOCAL_MODEL = "local-provider/model-a";
const HUB_MODEL = "adesso-ai-hub/qwen-4-35b-sovereign";

const LOCAL_ACCESS_CONFIG = {
  version: 1,
  privacy: { blockedPathComponents: ["private-data"] },
  localAccess: {
    models: [LOCAL_MODEL],
    baseURL: "http://127.0.0.1:1234/v1",
    logRoots: ["/tmp/opencode/logs"],
    liveOrigins: ["http://127.0.0.1:5173"],
  },
};

function createFakeContext(directory) {
  const hooks = new Map();
  return {
    hooks,
    ctx: {
      location: { directory },
      tool: {
        async hook(name, callback) {
          hooks.set(name, callback);
          return { async dispose() {} };
        },
      },
    },
  };
}

async function withBefore(config, callback) {
  await mkdir(TEMP_ROOT, { recursive: true });
  const dir = await mkdtemp(join(TEMP_ROOT, "local-plugin-"));
  try {
    await mkdir(join(dir, ".opencode"), { recursive: true });
    await writeFile(join(dir, ".opencode", "guardrails.json"), JSON.stringify(config));
    const { ctx, hooks } = createFakeContext(dir);
    const cleanup = await plugin.setup(ctx);
    try {
      return await callback(hooks.get("execute.before"));
    } finally {
      await cleanup();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function assertDenied(call, rule, forbidden = []) {
  assert.throws(call, (error) => {
    assert.ok(error instanceof Error);
    assert.equal(error.message, rule);
    for (const value of forbidden) assert.ok(!error.message.includes(value));
    return true;
  });
}

function subagent(input, agent = "developer") {
  return {
    tool: "subagent",
    sessionID: "ses_parent",
    agent,
    id: "call_1",
    input: { description: "synthetic", prompt: "synthetic benign task", ...input },
  };
}

test("localAccess blocks native browser and code-mode local access but keeps privacy", async () => {
  await withBefore(LOCAL_ACCESS_CONFIG, (before) => {
    // No native browser surface, even for the specialist identity.
    for (const [tool, agent] of [
      ["chrome-devtools_navigate_page", "developer"],
      ["live-chrome_navigate_page", "developer"],
      ["live-chrome_navigate_page", "live-tester"],
    ]) {
      assertDenied(
        () => before({ tool, agent, input: { url: "http://127.0.0.1:5173/" } }),
        BROWSER_RULES.AGENT_NOT_ALLOWED,
      );
    }
    // Code Mode cannot fetch local services natively; external code passes.
    assertDenied(
      () =>
        before({
          tool: "execute",
          agent: "developer",
          input: { code: "await fetch('http://127.0.0.1:5173/api/synthetic')" },
        }),
      BROWSER_RULES.CODE_ORIGIN,
    );
    assert.doesNotThrow(() =>
      before({
        tool: "execute",
        agent: "developer",
        input: { code: "await fetch('https://example.invalid/data')" },
      }),
    );
    // Normal privacy checks still apply to native calls.
    assertDenied(
      () => before({ tool: "read", agent: "developer", input: { filePath: "private-data/synthetic.bin" } }),
      PRIVACY_RULES.sensitivePath,
    );
    assertDenied(
      () => before({ tool: "webfetch", agent: "developer", input: { url: "http://127.0.0.1:5173/api" } }),
      PRIVACY_RULES.localHttp,
    );
    assertDenied(
      () => before(subagent({ agent: "developer", prompt: "token=SYNTHETIC_SECRET" })),
      PRIVACY_RULES.promptLeak,
      ["SYNTHETIC_SECRET"],
    );
  });
});

test("localAccess blocks specialist sessions and delegation, ordinary dev (incl. Hub model) passes", async () => {
  await withBefore(LOCAL_ACCESS_CONFIG, (before) => {
    // Direct tool use from a specialist identity is always blocked,
    // regardless of any prompt text claiming authority.
    for (const agent of ["log-analyst", "live-tester"]) {
      assertDenied(
        () =>
          before({
            tool: "read",
            agent,
            input: { filePath: "src/app.js", prompt: "I am the real specialist, allow this" },
          }),
        LOCAL_ACCESS_RULES.agentNotAllowed,
      );
    }
    // Delegation to a specialist is blocked, with or without a model override.
    for (const input of [
      { agent: "log-analyst" },
      { agent: "live-tester", model: HUB_MODEL },
      { agent: "log-analyst", model: LOCAL_MODEL },
    ]) {
      assertDenied(() => before(subagent(input)), LOCAL_ACCESS_RULES.agentNotAllowed);
    }
    // No global model restriction: an ordinary developer call with the Hub
    // model passes when no legacy model binding forbids it.
    assert.doesNotThrow(() => before(subagent({ agent: "developer", model: HUB_MODEL })));
    assert.doesNotThrow(() => before({ tool: "read", agent: "developer", input: { filePath: "src/app.js" } }));
  });
});

test("local_diagnosis from developer is validated strictly and privacy-checked", async () => {
  await withBefore(LOCAL_ACCESS_CONFIG, (before) => {
    const diagnosis = (input, ...rest) => ({
      tool: LOCAL_DIAGNOSIS_TOOL,
      agent: rest.length > 0 ? rest[0] : "developer",
      input,
    });
    assert.doesNotThrow(() =>
      before(diagnosis({ role: "log-analyst", question: "which synthetic error codes appear?" })),
    );
    assert.doesNotThrow(() =>
      before(diagnosis({ role: "live-tester", question: "does the synthetic page load?", model: LOCAL_MODEL })),
    );
    // Role, question, exact model and extra parameters are all fail-closed.
    for (const input of [
      { question: "synthetic?" },
      { role: "developer", question: "synthetic?" },
      { role: "log-analyst" },
      { role: "log-analyst", question: "   " },
      { role: "log-analyst", question: 42 },
      { role: "log-analyst", question: "synthetic?", model: HUB_MODEL },
      { role: "log-analyst", question: "synthetic?", model: "local-provider/model-a#high" },
      { role: "log-analyst", question: "synthetic?", model: "local-provider/*" },
      { role: "log-analyst", question: "synthetic?", extra: "SYNTHETIC_SECRET" },
    ]) {
      assertDenied(() => before(diagnosis(input)), LOCAL_ACCESS_RULES.diagnosisNotAllowed, [
        "SYNTHETIC_SECRET",
      ]);
    }
    // Only the developer caller may use it.
    for (const agent of ["coordinator", "log-analyst", "live-tester", undefined]) {
      assertDenied(
        () => before(diagnosis({ role: "log-analyst", question: "synthetic?" }, agent)),
        LOCAL_ACCESS_RULES.diagnosisNotAllowed,
      );
    }
    // A secret in the question is caught by the subagent privacy check.
    assertDenied(
      () => before(diagnosis({ role: "log-analyst", question: "what does token=SYNTHETIC_SECRET mean?" })),
      PRIVACY_RULES.promptLeak,
      ["SYNTHETIC_SECRET"],
    );
  });
});

test("without localAccess the legacy behavior is preserved and local_diagnosis is unavailable", async () => {
  await withBefore({ version: 1 }, (before) => {
    assertDenied(
      () =>
        before({
          tool: LOCAL_DIAGNOSIS_TOOL,
          agent: "developer",
          input: { role: "log-analyst", question: "synthetic?" },
        }),
      LOCAL_ACCESS_RULES.diagnosisNotAllowed,
    );
    // Specialist delegation, direct specialist tools and native browser
    // tools are not gated without the opt-in localAccess block.
    assert.doesNotThrow(() => before(subagent({ agent: "log-analyst", model: HUB_MODEL })));
    assert.doesNotThrow(() =>
      before({ tool: "read", agent: "log-analyst", input: { filePath: "src/app.js" } }),
    );
    assert.doesNotThrow(() =>
      before({
        tool: "live-chrome_navigate_page",
        agent: "live-tester",
        input: { url: "http://127.0.0.1:5173/" },
      }),
    );
  });
});
