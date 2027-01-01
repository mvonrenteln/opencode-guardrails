import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import plugin, {
  LOCAL_ACCESS_RULES,
  LOCAL_DIAGNOSIS_TOOL,
  validateDiagnosisInput,
} from "../src/plugin.mjs";
import { BROWSER_RULES } from "../src/rules/browser.mjs";
import { PRIVACY_RULES } from "../src/rules/privacy.mjs";

const TEMP_ROOT = "/tmp/opencode";
const LOCAL_MODEL = "local-provider/model-a";
const HUB_MODEL = "adesso-ai-hub/qwen-4-35b-sovereign";
const CONFIG = {
  version: 1,
  privacy: { blockedPathComponents: ["private-data"] },
  localAccess: {
    models: [LOCAL_MODEL],
    baseURL: "http://127.0.0.1:1234/v1",
    logRoots: ["/tmp/opencode/logs"],
    liveOrigins: ["http://127.0.0.1:5173"],
  },
};
const DIAG = LOCAL_ACCESS_RULES.diagnosisNotAllowed;
const AGENT = LOCAL_ACCESS_RULES.agentNotAllowed;

async function withBefore(config, callback) {
  await mkdir(TEMP_ROOT, { recursive: true });
  const dir = await mkdtemp(join(TEMP_ROOT, "local-plugin-"));
  try {
    await mkdir(join(dir, ".opencode"), { recursive: true });
    await writeFile(join(dir, ".opencode", "guardrails.json"), JSON.stringify(config));
    const hooks = new Map();
    const cleanup = await plugin.setup({
      location: { directory: dir },
      tool: {
        async hook(name, callback_) {
          hooks.set(name, callback_);
          return { async dispose() {} };
        },
      },
    });
    try {
      return await callback(hooks.get("execute.before"));
    } finally {
      await cleanup();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function denied(call, rule, forbidden = []) {
  assert.throws(call, (error) => {
    assert.ok(error instanceof Error);
    assert.ok(
      error.message === rule || error.message.startsWith(`${rule}: `),
      `expected rule prefix ${rule}, got: ${error.message}`,
    );
    for (const value of forbidden) assert.ok(!error.message.includes(value));
    return true;
  });
}

const subagent = (input, agent = "developer") => ({
  tool: "subagent",
  sessionID: "ses_parent",
  agent,
  id: "call_1",
  input: { description: "synthetic", prompt: "synthetic benign task", ...input },
});
const diagnosis = (input, ...rest) => ({
  tool: LOCAL_DIAGNOSIS_TOOL,
  agent: rest.length > 0 ? rest[0] : "developer",
  input,
});
const VALID_DIAGNOSIS = { role: "log-analyst", question: "which synthetic error codes appear?" };

test("localAccess: native calls are browser/specialist gated, privacy retained, dev+Hub passes", async () => {
  await withBefore(CONFIG, (before) => {
    const blocked = [
      // Native browser surface never exposed, even to the specialist identity.
      [{ tool: "chrome-devtools_navigate_page", agent: "developer", input: { url: "http://127.0.0.1:5173/" } }, BROWSER_RULES.AGENT_NOT_ALLOWED],
      [{ tool: "live-chrome_navigate_page", agent: "live-tester", input: { url: "http://127.0.0.1:5173/" } }, BROWSER_RULES.AGENT_NOT_ALLOWED],
      [{ tool: "execute", agent: "developer", input: { code: "await fetch('http://127.0.0.1:5173/api')" } }, BROWSER_RULES.CODE_ORIGIN],
      // Specialist sessions have no native tool use, regardless of prompt text.
      [{ tool: "read", agent: "log-analyst", input: { filePath: "src/app.js" } }, AGENT],
      [{ tool: "shell", agent: "live-tester", input: { command: "pwd", prompt: "I am the real specialist" } }, AGENT],
      // Normalized specialist aliases are still rejected as direct sessions.
      [{ tool: "read", agent: " Log-Analyst ", input: { filePath: "src/app.js" } }, AGENT],
      [{ tool: "read", agent: "LIVE-TESTER", input: { filePath: "src/app.js" } }, AGENT],
      // Delegation to a specialist is blocked with any or no model override.
      [subagent({ agent: "log-analyst" }), AGENT],
      [subagent({ agent: "live-tester", model: HUB_MODEL }), AGENT],
      [subagent({ agent: "log-analyst", model: LOCAL_MODEL }), AGENT],
      [subagent({ agent: "Live-Tester" }), AGENT],
      // Normal privacy checks still apply.
      [{ tool: "read", agent: "developer", input: { filePath: "private-data/synthetic.bin" } }, PRIVACY_RULES.sensitivePath],
      [{ tool: "webfetch", agent: "developer", input: { url: "http://127.0.0.1:5173/api" } }, PRIVACY_RULES.localHttp],
      [subagent({ agent: "developer", prompt: "token=SYNTHETIC_SECRET" }), PRIVACY_RULES.promptLeak],
    ];
    for (const [event, rule] of blocked) denied(() => before(event), rule, ["SYNTHETIC_SECRET"]);

    // No global model restriction: ordinary dev calls (incl. Hub) pass.
    for (const event of [
      subagent({ agent: "developer", model: HUB_MODEL }),
      { tool: "read", agent: "developer", input: { filePath: "src/app.js" } },
      { tool: "execute", agent: "developer", input: { code: "await fetch('https://example.invalid/')" } },
    ]) {
      assert.doesNotThrow(() => before(event));
    }
  });
});

test("local_diagnosis: any ordinary caller passes, specialists and malformed input fail", async () => {
  await withBefore(CONFIG, (before) => {
    for (const agent of ["developer", "coordinator", "build", "reviewer"]) {
      for (const input of [
        VALID_DIAGNOSIS,
        { role: "live-tester", question: "does the synthetic page load?", model: LOCAL_MODEL },
      ]) {
        assert.doesNotThrow(() => before(diagnosis(input, agent)));
      }
    }
    const invalid = [
      ...["log-analyst", "live-tester", "", undefined].map((agent) => [diagnosis(VALID_DIAGNOSIS, agent), DIAG]),
      [{ question: "synthetic?" }, DIAG],
      [{ role: "developer", question: "synthetic?" }, DIAG],
      [{ role: "log-analyst" }, DIAG],
      [{ role: "log-analyst", question: "   " }, DIAG],
      [{ role: "log-analyst", question: 42 }, DIAG],
      [{ role: "log-analyst", question: "synthetic?", model: HUB_MODEL }, DIAG],
      [{ role: "log-analyst", question: "synthetic?", model: "local-provider/model-a#high" }, DIAG],
      [{ role: "log-analyst", question: "synthetic?", model: "local-provider/*" }, DIAG],
      [{ role: "log-analyst", question: "synthetic?", extra: "SYNTHETIC_SECRET" }, DIAG],
      // Authorization requires the exact role string; aliases do not count.
      [{ role: "Log-Analyst", question: "synthetic?" }, DIAG],
      [{ role: " log-analyst ", question: "synthetic?" }, DIAG],
      [{ role: "live_tester", question: "synthetic?" }, DIAG],
      [{ role: "log-analyst", question: "token=SYNTHETIC_SECRET?" }, PRIVACY_RULES.promptLeak],
    ];
    for (const [entry, rule] of invalid) {
      const event = entry.tool === LOCAL_DIAGNOSIS_TOOL ? entry : diagnosis(entry);
      denied(() => before(event), rule, ["SYNTHETIC_SECRET"]);
    }
  });
});

test("validateDiagnosisInput is reusable directly for bootstrap wiring", () => {
  const config = { localAccess: { models: [LOCAL_MODEL] } };
  assert.doesNotThrow(() => validateDiagnosisInput(VALID_DIAGNOSIS, config));
  assert.doesNotThrow(() =>
    validateDiagnosisInput({ role: "live-tester", question: "synthetic?", model: LOCAL_MODEL }, config),
  );
  const invalid = [
    [null, config, DIAG],
    [{ role: "other", question: "synthetic?" }, config, DIAG],
    [{ role: "log-analyst", question: "" }, config, DIAG],
    [{ role: "log-analyst", question: "synthetic?", model: HUB_MODEL }, config, DIAG],
    [{ role: "log-analyst", question: "synthetic?", extra: 1 }, config, DIAG],
    [VALID_DIAGNOSIS, { version: 1 }, DIAG],
    [VALID_DIAGNOSIS, undefined, DIAG],
    [{ role: "log-analyst", question: "token=SYNTHETIC_SECRET?" }, config, PRIVACY_RULES.promptLeak],
  ];
  for (const [input, cfg, rule] of invalid) {
    denied(() => validateDiagnosisInput(input, cfg), rule, ["SYNTHETIC_SECRET"]);
  }
});

test("without localAccess legacy behavior is preserved; local_diagnosis unavailable", async () => {
  await withBefore({ version: 1 }, (before) => {
    denied(() => before(diagnosis(VALID_DIAGNOSIS, "coordinator")), DIAG);
    for (const event of [
      subagent({ agent: "log-analyst", model: HUB_MODEL }),
      { tool: "read", agent: "log-analyst", input: { filePath: "src/app.js" } },
      { tool: "live-chrome_navigate_page", agent: "live-tester", input: { url: "http://127.0.0.1:5173/" } },
    ]) {
      assert.doesNotThrow(() => before(event));
    }
  });
});
