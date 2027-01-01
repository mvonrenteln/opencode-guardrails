import assert from "node:assert/strict";
import test from "node:test";
import { validateConfig } from "../src/config.mjs";
import { MODEL_RULES, checkModels } from "../src/rules/models.mjs";

const ALLOWED_MODEL = "provider/model-local";
const OTHER_MODEL = "provider/model-other";

function configWithBindings(bindings, enabled = true) {
  return validateConfig({
    version: 1,
    models: { enabled, bindings },
  });
}

function binding(overrides = {}) {
  return {
    match: "local",
    allowedModels: [ALLOWED_MODEL],
    baseUrl: "https://models.example.invalid/route",
    ...overrides,
  };
}

function assertModelBinding(error) {
  assert.ok(error instanceof Error);
  assert.ok(error.message.startsWith(`${MODEL_RULES.binding}: `));
  assert.ok(error.message.startsWith("PRIVACY_MODEL_BINDING: "));
  return true;
}

test("checkModels does nothing when models are disabled or bindings are empty", () => {
  const disabled = configWithBindings([binding()], false);
  assert.doesNotThrow(() => checkModels({ agent: "local", model: OTHER_MODEL }, disabled));

  const empty = validateConfig({ version: 1, models: { enabled: true, bindings: [] } });
  assert.doesNotThrow(() => checkModels({ agent: "local", model: OTHER_MODEL }, empty));

  assert.doesNotThrow(() =>
    checkModels({ agent: "local", model: OTHER_MODEL }, { models: { enabled: false, bindings: [binding()] } }),
  );
  assert.doesNotThrow(() =>
    checkModels({ agent: "local", model: OTHER_MODEL }, { models: { enabled: true, bindings: [] } }),
  );
});

test("checkModels allows an exact configured model when agent or model match is present", () => {
  const config = configWithBindings([binding()]);
  assert.doesNotThrow(() => checkModels({ agent: "local", model: ALLOWED_MODEL }, config));
  assert.doesNotThrow(() => checkModels({ agent: "LOCAL-REVIEWER", model: ALLOWED_MODEL }, config));
  assert.doesNotThrow(() => checkModels({ agent: "developer", model: ALLOWED_MODEL }, config));
  assert.doesNotThrow(() =>
    checkModels({ agent: "developer", model: ALLOWED_MODEL, modelId: ALLOWED_MODEL }, config),
  );
});

test("checkModels rejects a non-allowed or missing model without echoing input values", () => {
  const config = configWithBindings([binding()]);

  assert.throws(
    () => checkModels({ agent: "local", model: OTHER_MODEL }, config),
    (error) => {
      assertModelBinding(error);
      assert.ok(!error.message.includes(OTHER_MODEL));
      assert.ok(!error.message.includes("local"));
      return true;
    },
  );
  assert.throws(
    () => checkModels({ agent: "local", prompt: "SECRET_PROMPT" }, config),
    (error) => {
      assertModelBinding(error);
      assert.ok(!error.message.includes("SECRET_PROMPT"));
      return true;
    },
  );
  assert.throws(
    () => checkModels({ agent: "local", model: "" }, config),
    assertModelBinding,
  );
  assert.throws(
    () => checkModels({ agent: "developer", model: "prefix/local-suffix" }, config),
    assertModelBinding,
  );
});

test("checkModels requires exact case-sensitive model matching", () => {
  const config = configWithBindings([binding({ allowedModels: ["Provider/Model"] })]);
  assert.doesNotThrow(() => checkModels({ agent: "local", model: "Provider/Model" }, config));
  assert.throws(
    () => checkModels({ agent: "local", model: "provider/model" }, config),
    assertModelBinding,
  );
});

test("checkModels checks all matching bindings and leaves unrelated agents alone", () => {
  const config = configWithBindings([
    binding({ match: "local", allowedModels: [ALLOWED_MODEL] }),
    binding({
      match: "vision",
      allowedModels: ["provider/vision"],
      baseUrl: "https://models.example.invalid/route",
    }),
  ]);

  assert.doesNotThrow(() => checkModels({ agent: "local", model: ALLOWED_MODEL }, config));
  assert.doesNotThrow(() => checkModels({ agent: "vision", model: "provider/vision" }, config));
  assert.doesNotThrow(() => checkModels({ agent: "writer", model: OTHER_MODEL }, config));
  assert.throws(
    () => checkModels({ agent: "local", model: "provider/vision" }, config),
    assertModelBinding,
  );
  assert.throws(
    () => checkModels({ agent: "vision", model: ALLOWED_MODEL }, config),
    assertModelBinding,
  );
  assert.throws(
    () => checkModels({ agent: "local vision", model: ALLOWED_MODEL }, config),
    assertModelBinding,
  );
});

test("checkModels recognizes agent and model field variants", () => {
  const config = configWithBindings([binding()]);
  assert.doesNotThrow(() => checkModels({ agentType: "local", modelId: ALLOWED_MODEL }, config));
  assert.doesNotThrow(() => checkModels({ subagent_type: "local", model_id: ALLOWED_MODEL }, config));
  assert.throws(
    () => checkModels({ agentName: "local", model: OTHER_MODEL }, config),
    assertModelBinding,
  );
  assert.throws(
    () => checkModels({ agent: "developer", model_id: OTHER_MODEL, model: ALLOWED_MODEL }, config),
    assertModelBinding,
  );
});

test("checkModels ignores non-object or unrelated input and does not contact baseUrl", () => {
  const config = configWithBindings([
    binding({ baseUrl: "https://models.example.invalid/route" }),
  ]);
  let fetchCalls = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = () => {
    fetchCalls += 1;
    throw new Error("fetch must not be called");
  };
  try {
    assert.doesNotThrow(() => checkModels("free text mention local", config));
    assert.doesNotThrow(() => checkModels(null, config));
    assert.doesNotThrow(() => checkModels({ command: "local" }, config));
    assert.doesNotThrow(() => checkModels({ agent: "local", model: ALLOWED_MODEL }, config));
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(fetchCalls, 0);
});
