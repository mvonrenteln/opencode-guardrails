import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";
import { validateConfig } from "../src/config.mjs";
import { PRESETS } from "../src/presets.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "..");
test("built-in presets contain no project-specific configurations", () => {
  assert.deepEqual(Object.keys(PRESETS), ["npm-basic"]);
});

test("all built-in presets validate through the config schema", () => {
  assert.deepEqual(Object.keys(PRESETS), ["npm-basic"]);
  for (const preset of Object.values(PRESETS)) {
    assert.doesNotThrow(() => validateConfig(structuredClone(preset)));
  }
  assert.ok(Object.isFrozen(PRESETS));
  assert.ok(Object.isFrozen(PRESETS["npm-basic"].commands.allowedManagers));
});

test("npm-basic preset configures npm-only commands and generic privacy defaults", () => {
  const config = validateConfig({ version: 1, extends: "npm-basic" });
  assert.deepEqual(config.sessions, { enabled: true, maxContinuations: 1 });
  assert.deepEqual(config.shell, {
    enabled: true,
    requireAbsoluteWorkdir: true,
    confineToRoot: true,
    allowRegisteredWorktrees: true,
    worktreeDir: ".worktrees",
    forbid: ["substitution", "compound", "eval", "git-stash"],
  });
  assert.deepEqual(config.commands, {
    enabled: true,
    packageDir: ".",
    allowedManagers: [["npm"]],
    forbiddenManagers: ["npx", "yarn", "pnpm", "bun", "bunx", "corepack"],
    allowedScripts: [
      "test",
      "check",
      "lint",
      "lint:fix",
      "build",
      "dev",
      "preview",
      "typecheck",
      "install",
      "ci",
    ],
    runner: null,
  });
  assert.deepEqual(config.privacy, {
    enabled: true,
    blockedPathComponents: [],
    blockedFilePatterns: [],
    broadSearchFromRoot: true,
    localHttp: { enabled: true, allowedOrigins: [] },
    secrets: { enabled: true, protectedFiles: [], tokenPatterns: true },
    promptLeak: { enabled: true },
  });
  assert.deepEqual(config.models, { enabled: false, bindings: [] });
});

test("generic example config validates and inherits its preset", async () => {
  const example = JSON.parse(await readFile(resolve(REPO_ROOT, "examples", "npm-example.json"), "utf8"));
  const config = validateConfig(example);
  assert.equal(example.extends, "npm-basic");
  assert.equal(config.models.enabled, false);
  assert.deepEqual(config.commands.allowedManagers, [["npm"]]);
  assert.deepEqual(config.privacy.secrets.protectedFiles, [".env", ".env.*", "*.pem", "*.key"]);
});

test("editor schema is valid JSON and keeps vendor-specific values out of the core schema", async () => {
  const text = await readFile(resolve(REPO_ROOT, "schema", "guardrails.schema.json"), "utf8");
  const schema = JSON.parse(text);
  assert.equal(schema.type, "object");
  assert.equal(schema.properties.version.const, 1);
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(schema.properties.extends.enum, Object.keys(PRESETS));
  assert.ok(schema.properties.models);
  assert.ok(schema.properties.commands);
  assert.ok(schema.properties.privacy);
  assert.equal(/sample-agent|example-provider/i.test(text), false);
});
