import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  loadConfig,
  mergeConfig,
  resolveConfig,
  sanitizeConfigPointer,
  validateConfig,
} from "../src/config.mjs";
import { PRESETS } from "../src/presets.mjs";

const EXPECTED_DEFAULTS = {
  version: 1,
  sessions: { enabled: true, maxContinuations: 1 },
  shell: {
    enabled: true,
    requireAbsoluteWorkdir: true,
    confineToRoot: true,
    allowRegisteredWorktrees: true,
    worktreeDir: ".worktrees",
    forbid: ["substitution", "compound", "eval", "git-stash"],
  },
  commands: {
    enabled: true,
    packageDir: ".",
    allowedManagers: [],
    forbiddenManagers: [],
    allowedScripts: [],
    runner: null,
  },
  privacy: {
    enabled: true,
    blockedPathComponents: [],
    blockedFilePatterns: [],
    broadSearchFromRoot: true,
    localHttp: { enabled: true, allowedOrigins: [] },
    secrets: { enabled: true, protectedFiles: [], tokenPatterns: true },
    promptLeak: { enabled: true },
  },
  models: { enabled: false, bindings: [] },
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

async function withTempDir(callback) {
  const dir = await mkdtemp(join(tmpdir(), "opencode-guardrails-config-"));
  try {
    return await callback(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function assertDeepFrozen(value) {
  if (value === null || typeof value !== "object") return;
  assert.ok(Object.isFrozen(value));
  for (const nested of Object.values(value)) assertDeepFrozen(nested);
}

test("validateConfig fills defaults for a minimal config", () => {
  const config = validateConfig({ version: 1 });
  assert.deepEqual(config, EXPECTED_DEFAULTS);
  assertDeepFrozen(config);
});

test("validateConfig accepts full explicit configuration and deep freezes it", () => {
  const raw = {
    version: 1,
    $schema: "./schema/guardrails.schema.json",
    sessions: { enabled: false, maxContinuations: 5 },
    shell: {
      enabled: false,
      requireAbsoluteWorkdir: false,
      confineToRoot: false,
      allowRegisteredWorktrees: false,
      worktreeDir: "agents/worktrees",
      forbid: ["eval", "git-stash"],
    },
    commands: {
      enabled: false,
      packageDir: "app",
      allowedManagers: [["corepack", "pnpm"], ["npm", "run"]],
      forbiddenManagers: ["bun"],
      allowedScripts: ["test", "build"],
      runner: {
        enabled: false,
        commands: [["task-gate"], ["node", "machinery/task-gate.mjs", "--"]],
        packageDirs: ["app"],
        wrappedScripts: ["test"],
      },
    },
    privacy: {
      enabled: false,
      blockedPathComponents: ["private"],
      blockedFilePatterns: ["*.db", "**/secret.txt"],
      broadSearchFromRoot: false,
      localHttp: {
        enabled: false,
        allowedOrigins: ["http://127.0.0.1:1234", "https://localhost:8443/"],
      },
      secrets: {
        enabled: false,
        protectedFiles: [".env", "**/.env.*"],
        tokenPatterns: false,
      },
      promptLeak: { enabled: false },
    },
    models: {
      enabled: true,
      bindings: [
        {
          match: "sample-agent",
          allowedModels: ["example-provider/example-model"],
          baseUrl: "https://models.example.invalid/route",
        },
        {
          match: "cloud",
          allowedModels: ["provider/model-a", "provider/model-b"],
          baseUrl: "https://models.example.invalid/route?region=eu",
        },
      ],
    },
  };

  const config = validateConfig(raw);
  const { $schema, ...expected } = raw;
  assert.deepEqual(config, expected);
  assert.equal("$schema" in config, false);
  assertDeepFrozen(config);
});

test("validateConfig returns a deep copy and does not mutate input or presets", () => {
  const raw = {
    version: 1,
    sessions: { enabled: false, maxContinuations: 2 },
    commands: { allowedScripts: ["test"] },
  };
  const config = validateConfig(raw);
  raw.sessions.enabled = true;
  raw.commands.allowedScripts.push("build");
  assert.equal(config.sessions.enabled, false);
  assert.deepEqual(config.commands.allowedScripts, ["test"]);

  const presetSnapshot = structuredClone(PRESETS["npm-basic"]);
  const extended = validateConfig({
    version: 1,
    extends: "npm-basic",
    commands: { allowedScripts: ["only-this"] },
  });
  assert.deepEqual(PRESETS["npm-basic"], presetSnapshot);
  assert.deepEqual(extended.commands.allowedManagers, [["npm"]]);
  assert.deepEqual(extended.commands.allowedScripts, ["only-this"]);
  assert.throws(() => {
    extended.sessions.enabled = false;
  }, TypeError);
});

test("extends merges objects recursively and replaces arrays", () => {
  const config = validateConfig({
    version: 1,
    extends: "npm-basic",
    shell: { forbid: ["eval"] },
    privacy: {
      localHttp: { allowedOrigins: ["http://127.0.0.1:3000"] },
    },
    commands: {
      runner: {
        commands: [["node", "scripts/run.mjs"]],
        packageDirs: ["pkg"],
      },
    },
  });

  assert.equal(config.sessions.enabled, true);
  assert.equal(config.sessions.maxContinuations, 1);
  assert.equal(config.shell.enabled, true);
  assert.deepEqual(config.shell.forbid, ["eval"]);
  assert.equal(config.shell.requireAbsoluteWorkdir, true);
  assert.equal(config.shell.worktreeDir, ".worktrees");
  assert.deepEqual(config.privacy.localHttp, {
    enabled: true,
    allowedOrigins: ["http://127.0.0.1:3000"],
  });
  assert.equal(config.privacy.secrets.enabled, true);
  assert.deepEqual(config.commands.allowedManagers, [["npm"]]);
  assert.deepEqual(config.commands.runner, {
    enabled: true,
    commands: [["node", "scripts/run.mjs"]],
    packageDirs: ["pkg"],
    wrappedScripts: [],
  });
});

test("recursive merge replaces an explicit runner object with null", () => {
  const base = { commands: { runner: { enabled: true, commands: [["task-gate"]] }, packageDir: "parcel" } };
  const override = { commands: { runner: null } };
  assert.deepEqual(mergeConfig(base, override), { commands: { runner: null, packageDir: "parcel" } });
  assert.deepEqual(base.commands.runner, { enabled: true, commands: [["task-gate"]] });
});

test("loadConfig reads .opencode/guardrails.json by default and supports configPath", async () => {
  await withTempDir(async (dir) => {
    await mkdir(join(dir, ".opencode"), { recursive: true });
    await writeFile(
      join(dir, ".opencode", "guardrails.json"),
      JSON.stringify({ version: 1, sessions: { maxContinuations: 0 } }),
    );
    const loaded = loadConfig(dir);
    assert.equal(loaded.sessions.maxContinuations, 0);
    assert.equal(loaded.sessions.enabled, true);
    assert.deepEqual(resolveConfig(dir), loaded);

    await mkdir(join(dir, "custom"), { recursive: true });
    await writeFile(
      join(dir, "custom", "guardrails.json"),
      JSON.stringify({ version: 1, commands: { packageDir: "app" } }),
    );
    assert.equal(
      loadConfig(dir, { configPath: "custom/guardrails.json" }).commands.packageDir,
      "app",
    );
    assert.equal(
      resolveConfig(dir, { configPath: join(dir, "custom", "guardrails.json") }).commands
        .packageDir,
      "app",
    );
  });
});

test("loadConfig fails closed for missing, unreadable and malformed files", async () => {
  await withTempDir(async (dir) => {
    assertConfigError(() => loadConfig(dir), "");

    await mkdir(join(dir, ".opencode"), { recursive: true });
    await writeFile(join(dir, ".opencode", "guardrails.json"), "{ not json");
    assertConfigError(() => loadConfig(dir), "");

    await writeFile(
      join(dir, ".opencode", "guardrails.json"),
      '{\n// JSONC comment is rejected\n"version": 1\n}',
    );
    assertConfigError(() => loadConfig(dir), "");

    await writeFile(join(dir, ".opencode", "guardrails.json"), "[1, 2, 3]");
    assertConfigError(() => loadConfig(dir), "");

    await writeFile(
      join(dir, ".opencode", "guardrails.json"),
      JSON.stringify({ version: 1, sessions: { maxContinuations: 9 } }),
    );
    assertConfigError(() => loadConfig(dir), "/sessions/maxContinuations", ["9"]);
  });
});

test("version is mandatory even when extends is present", () => {
  assertConfigError(() => validateConfig({ extends: "npm-basic" }), "/version");
  assertConfigError(() => validateConfig({ version: 2 }), "/version");
  assertConfigError(() => validateConfig({ version: "1" }), "/version");
});

test("invalid top-level values fail closed without leaking values", () => {
  assertConfigError(() => validateConfig(null), "");
  assertConfigError(() => validateConfig([]), "");
  assertConfigError(() => validateConfig("SECRET_TOP"), "");
  assertConfigError(
    () => validateConfig({ version: 1, extends: "SECRET_PRESET" }),
    "/extends",
    ["SECRET_PRESET"],
  );
  assertConfigError(
    () => validateConfig({ version: 1, extends: ["npm-basic"] }),
    "/extends",
  );
  assertConfigError(
    () => validateConfig({ version: 1, $schema: 42 }),
    "/$schema",
    ["42"],
  );
  // Unknown keys are reported at the nearest safe parent; the key name
  // itself is arbitrary user input and must never appear in the message.
  assertConfigError(
    () => validateConfig({ version: 1, unknownGroup: "SECRET_UNKNOWN" }),
    "",
    ["SECRET_UNKNOWN", "unknownGroup"],
  );
  assertConfigError(
    () => validateConfig({ version: 1, "bad/key": "SECRET_VALUE" }),
    "",
    ["SECRET_VALUE", "bad/key", "bad~1key"],
  );
});

test("sessions and shell validation rejects wrong types and values", () => {
  const cases = [
    [{ sessions: [] }, "/sessions"],
    [{ sessions: { enabled: "yes" } }, "/sessions/enabled", "yes"],
    [{ sessions: { maxContinuations: -1 } }, "/sessions/maxContinuations", "-1"],
    [{ sessions: { maxContinuations: 6 } }, "/sessions/maxContinuations", "6"],
    [{ sessions: { maxContinuations: 1.5 } }, "/sessions/maxContinuations", "1.5"],
    [{ sessions: { maxContinuations: "1" } }, "/sessions/maxContinuations", "1"],
    [{ sessions: { extra: "SECRET_SESSION" } }, "/sessions", "SECRET_SESSION"],
    [{ shell: "off" }, "/shell"],
    [{ shell: { enabled: 1 } }, "/shell/enabled"],
    [{ shell: { requireAbsoluteWorkdir: "true" } }, "/shell/requireAbsoluteWorkdir"],
    [{ shell: { confineToRoot: null } }, "/shell/confineToRoot"],
    [{ shell: { allowRegisteredWorktrees: 0 } }, "/shell/allowRegisteredWorktrees"],
    [{ shell: { worktreeDir: 5 } }, "/shell/worktreeDir", "5"],
    [{ shell: { worktreeDir: "" } }, "/shell/worktreeDir"],
    [{ shell: { worktreeDir: "/tmp/worktrees" } }, "/shell/worktreeDir"],
    [{ shell: { worktreeDir: "C:\\worktrees" } }, "/shell/worktreeDir"],
    [{ shell: { worktreeDir: "../worktrees" } }, "/shell/worktreeDir"],
    [{ shell: { worktreeDir: "agents/../worktrees" } }, "/shell/worktreeDir"],
    [{ shell: { worktreeDir: "." } }, "/shell/worktreeDir"],
    [{ shell: { forbid: "eval" } }, "/shell/forbid"],
    [{ shell: { forbid: ["SECRET_FORBID"] } }, "/shell/forbid/0", "SECRET_FORBID"],
    [{ shell: { forbid: [42] } }, "/shell/forbid/0", "42"],
    [{ shell: { unknown: true } }, "/shell", "unknown"],
  ];
  for (const [config, pointer, forbidden] of cases) {
    assertConfigError(
      () => validateConfig({ version: 1, ...config }),
      pointer,
      forbidden ? [forbidden] : [],
    );
  }
});

test("commands validation rejects wrong types and malformed runner objects", () => {
  const cases = [
    [{ commands: null }, "/commands"],
    [{ commands: { enabled: "on" } }, "/commands/enabled"],
    [{ commands: { packageDir: 5 } }, "/commands/packageDir", "5"],
    [{ commands: { packageDir: "" } }, "/commands/packageDir"],
    [{ commands: { allowedManagers: "npm" } }, "/commands/allowedManagers"],
    [{ commands: { allowedManagers: ["npm"] } }, "/commands/allowedManagers/0"],
    [{ commands: { allowedManagers: [[]] } }, "/commands/allowedManagers/0"],
    [{ commands: { allowedManagers: [["npm", ""]] } }, "/commands/allowedManagers/0/1"],
    [{ commands: { allowedManagers: [["npm", 2]] } }, "/commands/allowedManagers/0/1", "2"],
    [{ commands: { forbiddenManagers: "npx" } }, "/commands/forbiddenManagers"],
    [{ commands: { forbiddenManagers: [""] } }, "/commands/forbiddenManagers/0"],
    [{ commands: { allowedScripts: [true] } }, "/commands/allowedScripts/0", "true"],
    [{ commands: { runner: "task-gate" } }, "/commands/runner"],
    [{ commands: { runner: [] } }, "/commands/runner"],
    [{ commands: { runner: { enabled: "yes" } } }, "/commands/runner/enabled"],
    [{ commands: { runner: { commands: "task-gate" } } }, "/commands/runner/commands"],
    [{ commands: { runner: { commands: [[]] } } }, "/commands/runner/commands/0"],
    [{ commands: { runner: { commands: [["task-gate", 7]] } } }, "/commands/runner/commands/0/1", "7"],
    [{ commands: { runner: { packageDirs: ["parcel", 7] } } }, "/commands/runner/packageDirs/1", "7"],
    [{ commands: { runner: { wrappedScripts: [""] } } }, "/commands/runner/wrappedScripts/0"],
    [{ commands: { runner: { requiredFor: ["build"] } } }, "/commands/runner", "requiredFor"],
    [{ commands: { runner: { unknown: true } } }, "/commands/runner", "unknown"],
    [{ commands: { unknown: true } }, "/commands", "unknown"],
  ];
  for (const [config, pointer, forbidden] of cases) {
    assertConfigError(
      () => validateConfig({ version: 1, ...config }),
      pointer,
      forbidden ? [forbidden] : [],
    );
  }
});

test("privacy validation checks globs, origins and nested objects", () => {
  const cases = [
    [{ privacy: [] }, "/privacy"],
    [{ privacy: { enabled: "true" } }, "/privacy/enabled"],
    [{ privacy: { blockedPathComponents: "private-data" } }, "/privacy/blockedPathComponents"],
    [{ privacy: { blockedPathComponents: [""] } }, "/privacy/blockedPathComponents/0"],
    [{ privacy: { blockedPathComponents: [3] } }, "/privacy/blockedPathComponents/0", "3"],
    [{ privacy: { blockedFilePatterns: ["[unterminated"] } }, "/privacy/blockedFilePatterns/0"],
    [{ privacy: { blockedFilePatterns: ["bad\\"] } }, "/privacy/blockedFilePatterns/0"],
    [{ privacy: { blockedFilePatterns: ["[SECRET_PATTERN"] } }, "/privacy/blockedFilePatterns/0", "SECRET_PATTERN"],
    [{ privacy: { broadSearchFromRoot: "yes" } }, "/privacy/broadSearchFromRoot"],
    [{ privacy: { localHttp: true } }, "/privacy/localHttp"],
    [{ privacy: { localHttp: { enabled: 1 } } }, "/privacy/localHttp/enabled"],
    [{ privacy: { localHttp: { allowedOrigins: "http://localhost" } } }, "/privacy/localHttp/allowedOrigins"],
    [{ privacy: { localHttp: { allowedOrigins: ["SECRET_ORIGIN"] } } }, "/privacy/localHttp/allowedOrigins/0", "SECRET_ORIGIN"],
    [{ privacy: { localHttp: { allowedOrigins: ["ftp://example.com"] } } }, "/privacy/localHttp/allowedOrigins/0", "ftp://example.com"],
    [{ privacy: { localHttp: { allowedOrigins: ["http://example.com/path"] } } }, "/privacy/localHttp/allowedOrigins/0", "example.com"],
    [{ privacy: { localHttp: { unknown: true } } }, "/privacy/localHttp", "unknown"],
    [{ privacy: { secrets: null } }, "/privacy/secrets"],
    [{ privacy: { secrets: { enabled: "no" } } }, "/privacy/secrets/enabled"],
    [{ privacy: { secrets: { protectedFiles: ["[]"] } } }, "/privacy/secrets/protectedFiles/0"],
    [{ privacy: { secrets: { tokenPatterns: 1 } } }, "/privacy/secrets/tokenPatterns"],
    [{ privacy: { secrets: { extra: true } } }, "/privacy/secrets", "extra"],
    [{ privacy: { promptLeak: false } }, "/privacy/promptLeak"],
    [{ privacy: { promptLeak: { enabled: "no" } } }, "/privacy/promptLeak/enabled"],
    [{ privacy: { promptLeak: { extra: true } } }, "/privacy/promptLeak", "extra"],
    [{ privacy: { unknown: true } }, "/privacy", "unknown"],
  ];
  for (const [config, pointer, forbidden] of cases) {
    assertConfigError(
      () => validateConfig({ version: 1, ...config }),
      pointer,
      forbidden ? [forbidden] : [],
    );
  }
});

test("models validation rejects malformed bindings and URLs", () => {
  const validBinding = {
    match: "sample-agent",
    allowedModels: ["provider/model"],
    baseUrl: "https://models.example.invalid/route",
  };
  const cases = [
    [{ models: [] }, "/models"],
    [{ models: { enabled: "yes" } }, "/models/enabled"],
    [{ models: { bindings: {} } }, "/models/bindings"],
    [{ models: { bindings: ["sample-agent"] } }, "/models/bindings/0"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, match: "" }] } }, "/models/bindings/0/match"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, match: "   " }] } }, "/models/bindings/0/match"],
    [{ models: { enabled: true, bindings: [{ allowedModels: validBinding.allowedModels, baseUrl: validBinding.baseUrl }] } }, "/models/bindings/0/match"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, match: 12 }] } }, "/models/bindings/0/match", "12"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, allowedModels: [] }] } }, "/models/bindings/0/allowedModels"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, allowedModels: [""] }] } }, "/models/bindings/0/allowedModels/0"],
    [{ models: { enabled: true, bindings: [{ match: validBinding.match, allowedModels: validBinding.allowedModels }] } }, "/models/bindings/0/baseUrl"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, baseUrl: "ftp://127.0.0.1/v1" }] } }, "/models/bindings/0/baseUrl", "ftp://"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, baseUrl: "file:///tmp/model" }] } }, "/models/bindings/0/baseUrl", "file://"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, baseUrl: "SECRET_URL" }] } }, "/models/bindings/0/baseUrl", "SECRET_URL"],
    [{ models: { enabled: true, bindings: [{ ...validBinding, extra: true }] } }, "/models/bindings/0", "extra"],
    [{ models: { enabled: true, bindings: [validBinding], extra: true } }, "/models", "extra"],
  ];
  for (const [config, pointer, forbidden] of cases) {
    assertConfigError(
      () => validateConfig({ version: 1, ...config }),
      pointer,
      forbidden ? [forbidden] : [],
    );
  }
});

test("baseUrl requires a real http(s) URL and rejects dot-segment tricks", () => {
  const validBinding = { match: "sample-agent", allowedModels: ["provider/model"], baseUrl: "https://models.example.invalid/route" };
  const invalid = [
    { ...validBinding, baseUrl: "https:example.org/v1" },
    { ...validBinding, baseUrl: "http://localhost:9000/api/.." },
    { ...validBinding, baseUrl: "http://localhost:9000/../v1" },
    { ...validBinding, baseUrl: "https://example.org/./v1" },
    { ...validBinding, baseUrl: "http://" },
    { ...validBinding, baseUrl: "https://" },
  ];
  for (const binding of invalid) {
    assertConfigError(
      () => validateConfig({ version: 1, models: { enabled: true, bindings: [binding] } }),
      "/models/bindings/0/baseUrl",
    );
  }
  const withQuery = validateConfig({
    version: 1,
    models: {
      enabled: true,
      bindings: [{ ...validBinding, baseUrl: "https://models.example.invalid/route?region=eu" }],
    },
  });
  assert.equal(withQuery.models.bindings[0].baseUrl, "https://models.example.invalid/route?region=eu");
});

test("allowedOrigins must be an exact scheme://host[:port] without path, query or fragment", () => {
  const invalid = [
    "http://localhost:9000/api/..",
    "http://localhost:9000/api",
    "https:example.org",
    "http://user:pass@localhost:9000",
    "http://localhost:9000?x=1",
    "http://localhost:9000#frag",
  ];
  for (const origin of invalid) {
    assertConfigError(
      () => validateConfig({ version: 1, privacy: { localHttp: { allowedOrigins: [origin] } } }),
      "/privacy/localHttp/allowedOrigins/0",
    );
  }
  const valid = validateConfig({
    version: 1,
    privacy: {
      localHttp: { allowedOrigins: ["http://localhost:9000", "https://127.0.0.1:8443/"] },
    },
  });
  assert.equal(valid.privacy.localHttp.allowedOrigins.length, 2);
});

test("baseUrl rejects percent-encoded dot segments and accepts other encoded paths", () => {
  const validBinding = { match: "sample-agent", allowedModels: ["provider/model"], baseUrl: "https://models.example.invalid/route" };
  const invalid = [
    { ...validBinding, baseUrl: "http://localhost:9000/a/%2e%2e/v1" },
    { ...validBinding, baseUrl: "http://localhost:9000/a/%2E%2E/v1" },
    { ...validBinding, baseUrl: "http://localhost:9000/a/%2e%2E/v1" },
    { ...validBinding, baseUrl: "http://localhost:9000/%2e/v1" },
    { ...validBinding, baseUrl: "http://localhost:9000/a/%2e/v1" },
  ];
  for (const binding of invalid) {
    assertConfigError(
      () => validateConfig({ version: 1, models: { enabled: true, bindings: [binding] } }),
      "/models/bindings/0/baseUrl",
    );
  }
  const encoded = validateConfig({
    version: 1,
    models: {
      enabled: true,
      bindings: [{ ...validBinding, baseUrl: "https://models.example.invalid/route/%20space" }],
    },
  });
  assert.equal(encoded.models.bindings[0].baseUrl, "https://models.example.invalid/route/%20space");
});

test("allowedOrigins rejects backslashes and remains exact scheme://host[:port]", () => {
  const invalid = [
    "https://example.org\\path",
    "https://example.org\\path/",
    "http://localhost:9000\\x",
  ];
  for (const origin of invalid) {
    assertConfigError(
      () => validateConfig({ version: 1, privacy: { localHttp: { allowedOrigins: [origin] } } }),
      "/privacy/localHttp/allowedOrigins/0",
    );
  }
  const valid = validateConfig({
    version: 1,
    privacy: { localHttp: { allowedOrigins: ["http://localhost:9000"] } },
  });
  assert.equal(valid.privacy.localHttp.allowedOrigins.length, 1);
});

test("all configuration errors follow the pointer-only error format", () => {
  const secret = "SECRET_MARKER_DO_NOT_ECHO";
  const failures = [
    () => validateConfig({ version: 1, sessions: { maxContinuations: secret } }),
    () => validateConfig({ version: 1, extends: secret }),
    () => validateConfig({ version: 1, commands: { packageDir: secret, allowedManagers: [[secret, ""]] } }),
    () => validateConfig({ version: 1, models: { enabled: true, bindings: [{ match: secret, allowedModels: [], baseUrl: secret }] } }),
  ];
  for (const failure of failures) {
    assert.throws(failure, (error) => {
      assert.match(error.message, /^GUARDRAILS_CONFIG_INVALID:(?:\/|$)/);
      assert.ok(!error.message.includes(secret));
      return true;
    });
  }
});

test("config pointer sanitization keeps only known schema components and indices", () => {
  assert.equal(sanitizeConfigPointer(""), "");
  assert.equal(sanitizeConfigPointer("/sessions/maxContinuations"), "/sessions/maxContinuations");
  assert.equal(sanitizeConfigPointer("/commands/runner/packageDirs/1"), "/commands/runner/packageDirs/1");
  assert.equal(sanitizeConfigPointer("/localAccess/models/0/baseUrl"), "/localAccess/models/0/baseUrl");
  assert.equal(sanitizeConfigPointer("/$schema"), "/$schema");
  // Unknown, secret-like, or control-character components truncate the pointer.
  assert.equal(sanitizeConfigPointer("/privacy/GITHUB_TOKEN"), "/privacy");
  assert.equal(sanitizeConfigPointer("/SECRET_TOKEN"), "");
  assert.equal(sanitizeConfigPointer("/sessions/maxContinuations\n"), "/sessions");
  assert.equal(sanitizeConfigPointer("/unknownGroup/extra"), "");
});
