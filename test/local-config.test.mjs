import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import test from "node:test";
import { loadConfig, validateConfig } from "../src/config.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const TEMP_ROOT = "/tmp/opencode";

const VALID_LOCAL_ACCESS = {
  models: ["local-provider/model-a"],
  baseURL: "http://127.0.0.1:1234/v1",
  logRoots: ["/tmp/opencode/logs"],
  liveOrigins: ["http://127.0.0.1:5173"],
};

function assertConfigError(fn, pointer, forbiddenValues = []) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof Error);
    assert.equal(error.message, `GUARDRAILS_CONFIG_INVALID:${pointer}`);
    for (const value of forbiddenValues) {
      assert.ok(!error.message.includes(value));
    }
    return true;
  });
}

function assertDeepFrozen(value) {
  if (value === null || typeof value !== "object") return;
  assert.ok(Object.isFrozen(value));
  for (const nested of Object.values(value)) assertDeepFrozen(nested);
}

async function withTempDir(callback) {
  await mkdir(TEMP_ROOT, { recursive: true });
  const dir = await mkdtemp(join(TEMP_ROOT, "local-config-"));
  try {
    return await callback(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function withLocalAccess(overrides) {
  return validateConfig({
    version: 1,
    localAccess: { ...VALID_LOCAL_ACCESS, ...overrides },
  });
}

test("absent localAccess stays undefined and leaves existing defaults and legacy models intact", () => {
  const config = validateConfig({ version: 1 });
  assert.equal(config.localAccess, undefined);
  assert.equal("localAccess" in config, false);

  const legacy = validateConfig({
    version: 1,
    privacy: { enabled: false },
    models: {
      enabled: true,
      bindings: [
        {
          match: "sample-agent",
          allowedModels: ["provider/model"],
          baseUrl: "https://models.example.invalid/route?region=eu",
        },
      ],
    },
  });
  assert.equal(legacy.privacy.enabled, false);
  assert.equal(legacy.models.bindings[0].baseUrl, "https://models.example.invalid/route?region=eu");
  assert.equal("localAccess" in legacy, false);
});

test("localAccess accepts explicit local values, copies them and deep freezes the snapshot", () => {
  const raw = {
    version: 1,
    localAccess: {
      models: [...VALID_LOCAL_ACCESS.models],
      baseURL: VALID_LOCAL_ACCESS.baseURL,
      logRoots: [...VALID_LOCAL_ACCESS.logRoots],
      liveOrigins: [...VALID_LOCAL_ACCESS.liveOrigins],
    },
    models: {
      enabled: true,
      bindings: [
        {
          match: "sample-agent",
          allowedModels: ["provider/model"],
          baseUrl: "https://models.example.invalid/route",
        },
      ],
    },
  };
  const config = validateConfig(raw);
  assert.deepEqual(config.localAccess, VALID_LOCAL_ACCESS);
  assert.equal(config.models.bindings[0].baseUrl, "https://models.example.invalid/route");
  assertDeepFrozen(config);

  raw.localAccess.models.push("other-provider/model-b");
  raw.localAccess.logRoots.push("/tmp/opencode/other");
  assert.deepEqual(config.localAccess.models, VALID_LOCAL_ACCESS.models);
  assert.deepEqual(config.localAccess.logRoots, VALID_LOCAL_ACCESS.logRoots);
});

test("localAccess accepts loopback literal variants with explicit ports and optional /v1", () => {
  for (const baseURL of [
    "http://127.0.0.1:1234",
    "http://127.0.0.1:1234/",
    "http://127.0.0.1:1234/v1",
    "http://127.0.0.1:1234/v1/",
    "http://127.0.0.1:80/v1",
    "http://127.2.3.4:65535/v1",
    "http://[::1]:1234/v1",
  ]) {
    const config = withLocalAccess({ baseURL });
    assert.equal(config.localAccess.baseURL, baseURL);
  }
  for (const origin of [
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5173/",
    "http://[::1]:5173",
  ]) {
    const config = withLocalAccess({ liveOrigins: [origin] });
    assert.deepEqual(config.localAccess.liveOrigins, [origin]);
  }
  const multi = withLocalAccess({
    models: ["provider/model-a", "provider/model-b#high"],
    logRoots: ["/tmp/opencode/logs", "/tmp/opencode/service/logs/"],
  });
  assert.deepEqual(multi.localAccess.models, ["provider/model-a", "provider/model-b#high"]);
  assert.deepEqual(multi.localAccess.logRoots, [
    "/tmp/opencode/logs",
    "/tmp/opencode/service/logs/",
  ]);
});

test("loadConfig reads localAccess from the project configuration", async () => {
  await withTempDir(async (dir) => {
    await mkdir(join(dir, ".opencode"), { recursive: true });
    await writeFile(
      join(dir, ".opencode", "guardrails.json"),
      JSON.stringify({ version: 1, localAccess: VALID_LOCAL_ACCESS }),
    );
    const loaded = loadConfig(dir);
    assert.deepEqual(loaded.localAccess, VALID_LOCAL_ACCESS);
  });
});

test("localAccess rejects missing, empty, malformed or unknown fields", () => {
  const cases = [
    [null, "/localAccess"],
    [[], "/localAccess"],
    ["enabled", "/localAccess"],
    [{}, "/localAccess/models"],
    [{ models: VALID_LOCAL_ACCESS.models }, "/localAccess/baseURL"],
    [{ models: VALID_LOCAL_ACCESS.models, baseURL: VALID_LOCAL_ACCESS.baseURL }, "/localAccess/logRoots"],
    [
      {
        models: VALID_LOCAL_ACCESS.models,
        baseURL: VALID_LOCAL_ACCESS.baseURL,
        logRoots: VALID_LOCAL_ACCESS.logRoots,
      },
      "/localAccess/liveOrigins",
    ],
    // Unknown localAccess keys are reported at /localAccess, never echoed.
    [{ ...VALID_LOCAL_ACCESS, enabled: true }, "/localAccess"],
    [{ ...VALID_LOCAL_ACCESS, extra: true }, "/localAccess"],
    [{ ...VALID_LOCAL_ACCESS, models: [] }, "/localAccess/models"],
    [{ ...VALID_LOCAL_ACCESS, models: "provider/model" }, "/localAccess/models"],
    [{ ...VALID_LOCAL_ACCESS, models: ["provider/model", ""] }, "/localAccess/models/1"],
    [{ ...VALID_LOCAL_ACCESS, models: ["provider/model", 1] }, "/localAccess/models/1"],
    [{ ...VALID_LOCAL_ACCESS, logRoots: [] }, "/localAccess/logRoots"],
    [{ ...VALID_LOCAL_ACCESS, logRoots: "/tmp/opencode/logs" }, "/localAccess/logRoots"],
    [{ ...VALID_LOCAL_ACCESS, liveOrigins: [] }, "/localAccess/liveOrigins"],
    [{ ...VALID_LOCAL_ACCESS, liveOrigins: "http://127.0.0.1:5173" }, "/localAccess/liveOrigins"],
  ];
  for (const [localAccess, pointer] of cases) {
    assertConfigError(() => validateConfig({ version: 1, localAccess }), pointer);
  }
});

test("localAccess models require exact provider/model identifiers without wildcards", () => {
  const invalid = [
    "provider",
    "/model",
    "provider/",
    "provider/model/extra",
    "provider/*",
    "*/model",
    "provider/model*",
    "provider/model?",
    "provider/[ab]",
    "provider/model name",
    " provider/model",
    "provider/model ",
  ];
  for (const model of invalid) {
    assertConfigError(() => withLocalAccess({ models: [model] }), "/localAccess/models/0");
  }
});

test("localAccess baseURL requires plain http loopback literal, explicit port and safe path", () => {
  const invalid = [
    "https://127.0.0.1:1234/v1",
    "ftp://127.0.0.1:1234/v1",
    "http://localhost:1234/v1",
    "http://example.com:1234/v1",
    "http://0.0.0.0:1234/v1",
    "http://127.1:1234/v1",
    "http://127.0.0.1/v1",
    "http://127.0.0.1:/v1",
    "http://127.0.0.1:0/v1",
    "http://127.0.0.1:65536/v1",
    "http://127.0.0.1:01234/v1",
    "http://user:pass@127.0.0.1:1234/v1",
    "http://user@127.0.0.1:1234/v1",
    "http://127.0.0.1:1234/v1?x=1",
    "http://127.0.0.1:1234/v1?",
    "http://127.0.0.1:1234/v1#frag",
    "http://127.0.0.1:1234/v2",
    "http://127.0.0.1:1234/v1/chat",
    "http://127.0.0.1:1234/../v1",
    "http://127.0.0.1:1234/%2e%2e/v1",
    "http://127.0.0.1:1234\\@example.com/v1",
    " http://127.0.0.1:1234/v1",
    "http://127.0.0.1:1234/v1\n",
  ];
  for (const baseURL of invalid) {
    assertConfigError(
      () => withLocalAccess({ baseURL }),
      "/localAccess/baseURL",
      [baseURL.trim()],
    );
  }
  for (const baseURL of [null, 1234, {}, []]) {
    assertConfigError(() => withLocalAccess({ baseURL }), "/localAccess/baseURL");
  }
});

test("localAccess liveOrigins require exact loopback http origins with explicit ports", () => {
  const invalid = [
    "https://127.0.0.1:5173",
    "http://localhost:5173",
    "http://example.com:5173",
    "http://127.0.0.1",
    "http://127.0.0.1:0",
    "http://127.0.0.1:65536",
    "http://127.0.0.1:05173",
    "http://user:pass@127.0.0.1:5173",
    "http://127.0.0.1:5173/path",
    "http://127.0.0.1:5173/v1",
    "http://127.0.0.1:5173?x=1",
    "http://127.0.0.1:5173#frag",
    "http://127.0.0.1:5173\\x",
    " http://127.0.0.1:5173",
  ];
  for (const origin of invalid) {
    assertConfigError(
      () => withLocalAccess({ liveOrigins: [origin] }),
      "/localAccess/liveOrigins/0",
      [origin.trim()],
    );
  }
  for (const liveOrigins of [null, 1234, [1]]) {
    assertConfigError(
      () => withLocalAccess({ liveOrigins }),
      Array.isArray(liveOrigins) ? "/localAccess/liveOrigins/0" : "/localAccess/liveOrigins",
    );
  }
});

test("localAccess logRoots reject unsafe, relative, traversal, wildcard and protected paths", () => {
  const invalid = [
    "",
    "   ",
    "logs",
    "./logs",
    "/",
    "//server/share",
    "/tmp/../etc",
    "/tmp/./logs",
    "/tmp//logs",
    "/tmp/opencode/*",
    "/tmp/opencode/[a]",
    "/tmp/opencode/logs%2f..",
    "/tmp/opencode/%2e%2e/logs",
    "/tmp/opencode/.env",
    "/tmp/opencode/data.db",
    "/tmp/opencode/credentials",
    "/tmp/opencode/id_rsa",
    "/tmp/opencode/logs\n",
    "/tmp/opencode\\logs",
    "C:\\logs",
    "file:///tmp/opencode/logs",
    "~/logs",
  ];
  for (const root of invalid) {
    assertConfigError(() => withLocalAccess({ logRoots: [root] }), "/localAccess/logRoots/0");
  }
  assertConfigError(() => withLocalAccess({ logRoots: [1] }), "/localAccess/logRoots/0");
});

test("localAccess cannot coexist with weakened privacy protections", () => {
  const weakened = [
    [{ enabled: false }, "/privacy/enabled"],
    [{ promptLeak: { enabled: false } }, "/privacy/promptLeak/enabled"],
    [{ localHttp: { enabled: false } }, "/privacy/localHttp/enabled"],
    [{ localHttp: { allowedOrigins: ["http://127.0.0.1:5173"] } }, "/privacy/localHttp/allowedOrigins"],
    [{ localHttp: { allowedOrigins: ["https://example.invalid"] } }, "/privacy/localHttp/allowedOrigins"],
  ];
  for (const [privacy, pointer] of weakened) {
    assertConfigError(
      () => validateConfig({ version: 1, localAccess: VALID_LOCAL_ACCESS, privacy }),
      pointer,
    );
  }
  assertConfigError(
    () =>
      validateConfig({
        version: 1,
        extends: "npm-basic",
        localAccess: VALID_LOCAL_ACCESS,
        privacy: { promptLeak: { enabled: false } },
      }),
    "/privacy/promptLeak/enabled",
  );
  const enabled = validateConfig({
    version: 1,
    localAccess: VALID_LOCAL_ACCESS,
    privacy: { enabled: true },
  });
  assert.equal(enabled.privacy.enabled, true);
  assert.deepEqual(enabled.localAccess, VALID_LOCAL_ACCESS);
  // Without localAccess the same privacy settings remain valid (legacy).
  for (const [privacy] of weakened) {
    assert.doesNotThrow(() => validateConfig({ version: 1, privacy }));
  }
});

test("localAccess validation errors never echo configured values", () => {
  const marker = "SECRET_LOCAL_ACCESS_MARKER";
  const cases = [
    [() => withLocalAccess({ models: [`${marker}/*`] }), "/localAccess/models/0"],
    [() => withLocalAccess({ baseURL: `http://${marker}:1234/v1` }), "/localAccess/baseURL"],
    [() => withLocalAccess({ logRoots: [`/${marker}/*`] }), "/localAccess/logRoots/0"],
    [() => withLocalAccess({ liveOrigins: [`http://${marker}:5173`] }), "/localAccess/liveOrigins/0"],
    [() => withLocalAccess({ models: [marker] }), "/localAccess/models/0"],
  ];
  for (const [failure, pointer] of cases) {
    assertConfigError(failure, pointer, [marker]);
  }
});

test("editor schema describes localAccess as optional top-level group", async () => {
  const text = await readFile(join(REPO_ROOT, "schema", "guardrails.schema.json"), "utf8");
  const schema = JSON.parse(text);
  assert.equal(schema.properties.localAccess.$ref, "#/$defs/localAccess");
  const localAccess = schema.$defs.localAccess;
  assert.equal(localAccess.type, "object");
  assert.equal(localAccess.additionalProperties, false);
  assert.deepEqual([...localAccess.required].sort(), [
    "baseURL",
    "liveOrigins",
    "logRoots",
    "models",
  ]);
  for (const key of ["models", "logRoots", "liveOrigins"]) {
    assert.equal(localAccess.properties[key].minItems, 1);
  }
  assert.equal(localAccess.properties.baseURL.type, "string");
  assert.equal(/tiktok|live-database/i.test(text), false);
});
