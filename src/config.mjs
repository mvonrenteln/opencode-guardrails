import { readFileSync } from "node:fs";
import { posix, resolve, win32 } from "node:path";
import { globToRegExp } from "./glob.mjs";
import { PRESETS } from "./presets.mjs";

export const CONFIG_ERROR_PREFIX = "GUARDRAILS_CONFIG_INVALID:";
export const DEFAULT_CONFIG_PATH = ".opencode/guardrails.json";

const MISSING = Symbol("missing");

const FORBID_VALUES = new Set(["substitution", "compound", "eval", "git-stash"]);

const TOP_LEVEL_KEYS = new Set([
  "$schema",
  "extends",
  "version",
  "sessions",
  "shell",
  "commands",
  "privacy",
  "models",
]);

const RESOLVED_TOP_LEVEL_KEYS = new Set([
  "version",
  "sessions",
  "shell",
  "commands",
  "privacy",
  "models",
]);

const GROUP_KEYS = {
  sessions: new Set(["enabled", "maxContinuations"]),
  shell: new Set([
    "enabled",
    "requireAbsoluteWorkdir",
    "confineToRoot",
    "allowRegisteredWorktrees",
    "worktreeDir",
    "forbid",
  ]),
  commands: new Set([
    "enabled",
    "packageDir",
    "allowedManagers",
    "forbiddenManagers",
    "allowedScripts",
    "runner",
  ]),
  privacy: new Set([
    "enabled",
    "blockedPathComponents",
    "blockedFilePatterns",
    "broadSearchFromRoot",
    "localHttp",
    "secrets",
    "promptLeak",
  ]),
  models: new Set(["enabled", "bindings"]),
};

const RUNNER_KEYS = new Set([
  "enabled",
  "commands",
  "packageDirs",
  "wrappedScripts",
]);

const LOCAL_HTTP_KEYS = new Set(["enabled", "allowedOrigins"]);
const SECRETS_KEYS = new Set(["enabled", "protectedFiles", "tokenPatterns"]);
const PROMPT_LEAK_KEYS = new Set(["enabled"]);
const BINDING_KEYS = new Set(["match", "allowedModels", "baseUrl"]);

function fail(pointer) {
  throw new Error(`${CONFIG_ERROR_PREFIX}${pointer}`);
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function setOwn(object, key, value) {
  Object.defineProperty(object, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function joinPointer(base, key) {
  const escaped = String(key).replace(/~/g, "~0").replace(/\//g, "~1");
  return `${base}/${escaped}`;
}

function getField(object, key) {
  return hasOwn(object, key) ? object[key] : MISSING;
}

function cloneValue(value) {
  if (Array.isArray(value)) {
    const result = [];
    for (let index = 0; index < value.length; index += 1) {
      result.push(cloneValue(value[index]));
    }
    return result;
  }
  if (isPlainObject(value)) {
    const result = {};
    for (const key of Object.keys(value)) {
      setOwn(result, key, cloneValue(value[key]));
    }
    return result;
  }
  return value;
}

/**
 * Merge preset objects recursively; arrays, scalars and null replace wholesale.
 * Validation follows merging, so replacement does not make an invalid value valid.
 */
export function mergeConfig(base, override) {
  if (!isPlainObject(base) || !isPlainObject(override)) {
    return cloneValue(override);
  }
  const result = {};
  for (const key of Object.keys(base)) {
    setOwn(result, key, cloneValue(base[key]));
  }
  for (const key of Object.keys(override)) {
    if (hasOwn(result, key) && isPlainObject(result[key]) && isPlainObject(override[key])) {
      setOwn(result, key, mergeConfig(result[key], override[key]));
    } else {
      setOwn(result, key, cloneValue(override[key]));
    }
  }
  return result;
}

function deepFreeze(value) {
  if (value === null || typeof value !== "object") return value;
  for (const nested of Object.values(value)) deepFreeze(nested);
  return Object.freeze(value);
}

function expectObject(value, pointer) {
  if (!isPlainObject(value)) fail(pointer);
  return value;
}

function checkKeys(object, allowedKeys, pointer) {
  for (const key of Object.keys(object)) {
    if (!allowedKeys.has(key)) fail(joinPointer(pointer, key));
  }
}

function expectBoolean(value, pointer) {
  if (typeof value !== "boolean") fail(pointer);
  return value;
}

function expectNonEmptyString(value, pointer) {
  if (typeof value !== "string" || value.trim().length === 0) fail(pointer);
  return value;
}

function normalizeStringArray(value, pointer) {
  if (!Array.isArray(value)) fail(pointer);
  const result = [];
  for (let index = 0; index < value.length; index += 1) {
    result.push(expectNonEmptyString(value[index], joinPointer(pointer, index)));
  }
  return result;
}

function normalizeWorktreeDir(value, pointer) {
  const text = expectNonEmptyString(value, pointer);
  if (posix.isAbsolute(text) || win32.isAbsolute(text)) fail(pointer);
  const segments = text.split(/[\\/]/);
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    fail(pointer);
  }
  return segments.join("/");
}

function normalizeCommandArrays(value, pointer) {
  if (!Array.isArray(value)) fail(pointer);
  const result = [];
  for (let index = 0; index < value.length; index += 1) {
    const item = value[index];
    const itemPointer = joinPointer(pointer, index);
    if (!Array.isArray(item) || item.length === 0) fail(itemPointer);
    const command = [];
    for (let tokenIndex = 0; tokenIndex < item.length; tokenIndex += 1) {
      command.push(expectNonEmptyString(item[tokenIndex], joinPointer(itemPointer, tokenIndex)));
    }
    result.push(command);
  }
  return result;
}

function normalizeGlobs(value, pointer) {
  if (!Array.isArray(value)) fail(pointer);
  const result = [];
  for (let index = 0; index < value.length; index += 1) {
    const itemPointer = joinPointer(pointer, index);
    const pattern = expectNonEmptyString(value[index], itemPointer);
    try {
      globToRegExp(pattern);
    } catch {
      fail(itemPointer);
    }
    result.push(pattern);
  }
  return result;
}

function rawUrlPath(value) {
  const match = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*(\/[^?#]*)?/.exec(value);
  if (!match) return null;
  return match[1] ?? "";
}

function hasDotSegmentPath(value) {
  const path = rawUrlPath(value);
  if (path === null) return false;
  for (const segment of path.split("/")) {
    if (segment.length === 0) continue;
    let decoded = segment;
    if (segment.includes("%")) {
      try {
        decoded = decodeURIComponent(segment);
      } catch {
        continue;
      }
    }
    if (decoded === "." || decoded === "..") return true;
  }
  return false;
}

function normalizeOrigin(value, pointer) {
  const text = expectNonEmptyString(value, pointer);
  if (!/^https?:\/\//i.test(text)) fail(pointer);
  if (text.includes("\\")) fail(pointer);
  let url;
  try {
    url = new URL(text);
  } catch {
    fail(pointer);
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.hostname.length === 0 ||
    url.username.length > 0 ||
    url.password.length > 0 ||
    url.search.length > 0 ||
    url.hash.length > 0
  ) {
    fail(pointer);
  }
  const rawPath = rawUrlPath(text);
  if (rawPath === null || (rawPath !== "" && rawPath !== "/")) {
    fail(pointer);
  }
  return text;
}

function normalizeOrigins(value, pointer) {
  if (!Array.isArray(value)) fail(pointer);
  const result = [];
  for (let index = 0; index < value.length; index += 1) {
    result.push(normalizeOrigin(value[index], joinPointer(pointer, index)));
  }
  return result;
}

function normalizeBaseUrl(value, pointer) {
  const text = expectNonEmptyString(value, pointer);
  if (text !== text.trim()) fail(pointer);
  if (!/^https?:\/\//i.test(text)) fail(pointer);
  let url;
  try {
    url = new URL(text);
  } catch {
    fail(pointer);
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.hostname.length === 0
  ) {
    fail(pointer);
  }
  if (hasDotSegmentPath(text)) fail(pointer);
  return text;
}

function normalizeSessions(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/sessions");
  checkKeys(raw, GROUP_KEYS.sessions, "/sessions");

  const enabledRaw = getField(raw, "enabled");
  const enabled = enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/sessions/enabled");

  const maxRaw = getField(raw, "maxContinuations");
  let maxContinuations = 1;
  if (maxRaw !== MISSING) {
    if (
      typeof maxRaw !== "number" ||
      !Number.isInteger(maxRaw) ||
      maxRaw < 0 ||
      maxRaw > 5
    ) {
      fail("/sessions/maxContinuations");
    }
    maxContinuations = maxRaw;
  }

  return { enabled, maxContinuations };
}

function normalizeShell(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/shell");
  checkKeys(raw, GROUP_KEYS.shell, "/shell");

  const enabledRaw = getField(raw, "enabled");
  const enabled = enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/shell/enabled");

  const requireAbsoluteRaw = getField(raw, "requireAbsoluteWorkdir");
  const requireAbsoluteWorkdir =
    requireAbsoluteRaw === MISSING
      ? true
      : expectBoolean(requireAbsoluteRaw, "/shell/requireAbsoluteWorkdir");

  const confineRaw = getField(raw, "confineToRoot");
  const confineToRoot =
    confineRaw === MISSING ? true : expectBoolean(confineRaw, "/shell/confineToRoot");

  const worktreesRaw = getField(raw, "allowRegisteredWorktrees");
  const allowRegisteredWorktrees =
    worktreesRaw === MISSING
      ? true
      : expectBoolean(worktreesRaw, "/shell/allowRegisteredWorktrees");

  const worktreeDirRaw = getField(raw, "worktreeDir");
  const worktreeDir =
    worktreeDirRaw === MISSING
      ? ".worktrees"
      : normalizeWorktreeDir(worktreeDirRaw, "/shell/worktreeDir");

  const forbidRaw = getField(raw, "forbid");
  let forbid = ["substitution", "compound", "eval", "git-stash"];
  if (forbidRaw !== MISSING) {
    if (!Array.isArray(forbidRaw)) fail("/shell/forbid");
    forbid = [];
    for (let index = 0; index < forbidRaw.length; index += 1) {
      const itemPointer = joinPointer("/shell/forbid", index);
      const item = forbidRaw[index];
      if (typeof item !== "string" || !FORBID_VALUES.has(item)) fail(itemPointer);
      forbid.push(item);
    }
  }

  return {
    enabled,
    requireAbsoluteWorkdir,
    confineToRoot,
    allowRegisteredWorktrees,
    worktreeDir,
    forbid,
  };
}

function normalizeRunner(raw) {
  if (raw === MISSING || raw === null) return null;
  expectObject(raw, "/commands/runner");
  checkKeys(raw, RUNNER_KEYS, "/commands/runner");

  const enabledRaw = getField(raw, "enabled");
  const enabled =
    enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/commands/runner/enabled");

  const commandsRaw = getField(raw, "commands");
  const commands =
    commandsRaw === MISSING
      ? []
      : normalizeCommandArrays(commandsRaw, "/commands/runner/commands");

  const packageDirsRaw = getField(raw, "packageDirs");
  const packageDirs =
    packageDirsRaw === MISSING
      ? []
      : normalizeStringArray(packageDirsRaw, "/commands/runner/packageDirs");

  const wrappedScriptsRaw = getField(raw, "wrappedScripts");
  const wrappedScripts =
    wrappedScriptsRaw === MISSING
      ? []
      : normalizeStringArray(wrappedScriptsRaw, "/commands/runner/wrappedScripts");

  return { enabled, commands, packageDirs, wrappedScripts };
}

function normalizeCommands(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/commands");
  checkKeys(raw, GROUP_KEYS.commands, "/commands");

  const enabledRaw = getField(raw, "enabled");
  const enabled = enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/commands/enabled");

  const packageDirRaw = getField(raw, "packageDir");
  const packageDir =
    packageDirRaw === MISSING
      ? "."
      : expectNonEmptyString(packageDirRaw, "/commands/packageDir");

  const allowedManagersRaw = getField(raw, "allowedManagers");
  const allowedManagers =
    allowedManagersRaw === MISSING
      ? []
      : normalizeCommandArrays(allowedManagersRaw, "/commands/allowedManagers");

  const forbiddenManagersRaw = getField(raw, "forbiddenManagers");
  const forbiddenManagers =
    forbiddenManagersRaw === MISSING
      ? []
      : normalizeStringArray(forbiddenManagersRaw, "/commands/forbiddenManagers");

  const allowedScriptsRaw = getField(raw, "allowedScripts");
  const allowedScripts =
    allowedScriptsRaw === MISSING
      ? []
      : normalizeStringArray(allowedScriptsRaw, "/commands/allowedScripts");

  const runner = normalizeRunner(getField(raw, "runner"));

  return {
    enabled,
    packageDir,
    allowedManagers,
    forbiddenManagers,
    allowedScripts,
    runner,
  };
}

function normalizeLocalHttp(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/privacy/localHttp");
  checkKeys(raw, LOCAL_HTTP_KEYS, "/privacy/localHttp");

  const enabledRaw = getField(raw, "enabled");
  const enabled =
    enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/privacy/localHttp/enabled");

  const originsRaw = getField(raw, "allowedOrigins");
  const allowedOrigins =
    originsRaw === MISSING
      ? []
      : normalizeOrigins(originsRaw, "/privacy/localHttp/allowedOrigins");

  return { enabled, allowedOrigins };
}

function normalizeSecrets(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/privacy/secrets");
  checkKeys(raw, SECRETS_KEYS, "/privacy/secrets");

  const enabledRaw = getField(raw, "enabled");
  const enabled =
    enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/privacy/secrets/enabled");

  const filesRaw = getField(raw, "protectedFiles");
  const protectedFiles =
    filesRaw === MISSING
      ? []
      : normalizeGlobs(filesRaw, "/privacy/secrets/protectedFiles");

  const tokenPatternsRaw = getField(raw, "tokenPatterns");
  const tokenPatterns =
    tokenPatternsRaw === MISSING
      ? true
      : expectBoolean(tokenPatternsRaw, "/privacy/secrets/tokenPatterns");

  return { enabled, protectedFiles, tokenPatterns };
}

function normalizePromptLeak(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/privacy/promptLeak");
  checkKeys(raw, PROMPT_LEAK_KEYS, "/privacy/promptLeak");

  const enabledRaw = getField(raw, "enabled");
  const enabled =
    enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/privacy/promptLeak/enabled");

  return { enabled };
}

function normalizePrivacy(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/privacy");
  checkKeys(raw, GROUP_KEYS.privacy, "/privacy");

  const enabledRaw = getField(raw, "enabled");
  const enabled = enabledRaw === MISSING ? true : expectBoolean(enabledRaw, "/privacy/enabled");

  const componentsRaw = getField(raw, "blockedPathComponents");
  const blockedPathComponents =
    componentsRaw === MISSING
      ? []
      : normalizeStringArray(componentsRaw, "/privacy/blockedPathComponents");

  const patternsRaw = getField(raw, "blockedFilePatterns");
  const blockedFilePatterns =
    patternsRaw === MISSING
      ? []
      : normalizeGlobs(patternsRaw, "/privacy/blockedFilePatterns");

  const broadRaw = getField(raw, "broadSearchFromRoot");
  const broadSearchFromRoot =
    broadRaw === MISSING
      ? true
      : expectBoolean(broadRaw, "/privacy/broadSearchFromRoot");

  return {
    enabled,
    blockedPathComponents,
    blockedFilePatterns,
    broadSearchFromRoot,
    localHttp: normalizeLocalHttp(getField(raw, "localHttp")),
    secrets: normalizeSecrets(getField(raw, "secrets")),
    promptLeak: normalizePromptLeak(getField(raw, "promptLeak")),
  };
}

function normalizeBinding(raw, pointer) {
  expectObject(raw, pointer);
  checkKeys(raw, BINDING_KEYS, pointer);

  const matchRaw = getField(raw, "match");
  if (matchRaw === MISSING) fail(joinPointer(pointer, "match"));
  const match = expectNonEmptyString(matchRaw, joinPointer(pointer, "match"));

  const allowedRaw = getField(raw, "allowedModels");
  if (allowedRaw === MISSING) fail(joinPointer(pointer, "allowedModels"));
  const allowedPointer = joinPointer(pointer, "allowedModels");
  if (!Array.isArray(allowedRaw) || allowedRaw.length === 0) fail(allowedPointer);
  const allowedModels = [];
  for (let index = 0; index < allowedRaw.length; index += 1) {
    allowedModels.push(expectNonEmptyString(allowedRaw[index], joinPointer(allowedPointer, index)));
  }

  const baseUrlRaw = getField(raw, "baseUrl");
  if (baseUrlRaw === MISSING) fail(joinPointer(pointer, "baseUrl"));
  const baseUrl = normalizeBaseUrl(baseUrlRaw, joinPointer(pointer, "baseUrl"));

  return { match, allowedModels, baseUrl };
}

function normalizeModels(raw = MISSING) {
  if (raw === MISSING) raw = {};
  expectObject(raw, "/models");
  checkKeys(raw, GROUP_KEYS.models, "/models");

  const enabledRaw = getField(raw, "enabled");
  const enabled = enabledRaw === MISSING ? false : expectBoolean(enabledRaw, "/models/enabled");

  const bindingsRaw = getField(raw, "bindings");
  let bindings = [];
  if (bindingsRaw !== MISSING) {
    if (!Array.isArray(bindingsRaw)) fail("/models/bindings");
    bindings = [];
    for (let index = 0; index < bindingsRaw.length; index += 1) {
      bindings.push(
        normalizeBinding(bindingsRaw[index], joinPointer("/models/bindings", index)),
      );
    }
  }

  return { enabled, bindings };
}

function normalizeResolved(raw) {
  expectObject(raw, "");
  if (raw.version !== 1) fail("/version");
  checkKeys(raw, RESOLVED_TOP_LEVEL_KEYS, "");

  return deepFreeze({
    version: 1,
    sessions: normalizeSessions(getField(raw, "sessions")),
    shell: normalizeShell(getField(raw, "shell")),
    commands: normalizeCommands(getField(raw, "commands")),
    privacy: normalizePrivacy(getField(raw, "privacy")),
    models: normalizeModels(getField(raw, "models")),
  });
}

function validatePresets() {
  for (const preset of Object.values(PRESETS)) {
    validateConfig(preset);
  }
}

/** Validate a raw versioned config and return a deeply frozen resolved snapshot. */
export function validateConfig(raw) {
  if (!isPlainObject(raw)) fail("");
  if (!hasOwn(raw, "version") || raw.version !== 1) fail("/version");
  checkKeys(raw, TOP_LEVEL_KEYS, "");

  if (hasOwn(raw, "$schema") && typeof raw.$schema !== "string") {
    fail("/$schema");
  }

  let preset = null;
  if (hasOwn(raw, "extends")) {
    const presetName = raw.extends;
    if (typeof presetName !== "string" || !hasOwn(PRESETS, presetName)) {
      fail("/extends");
    }
    preset = PRESETS[presetName];
  }

  const body = {};
  for (const key of Object.keys(raw)) {
    if (key === "version" || key === "$schema" || key === "extends") continue;
    setOwn(body, key, cloneValue(raw[key]));
  }

  const mergedBody = preset === null ? body : mergeConfig(preset, body);
  const merged = { version: 1 };
  for (const key of Object.keys(mergedBody)) {
    setOwn(merged, key, cloneValue(mergedBody[key]));
  }
  return normalizeResolved(merged);
}

export function resolveConfig(root, options) {
  if (typeof root !== "string" || root.trim().length === 0) fail("");
  const resolvedOptions = options === undefined ? {} : options;
  if (!isPlainObject(resolvedOptions)) fail("");

  const rootPath = resolve(root);
  let filePath;
  if (hasOwn(resolvedOptions, "configPath")) {
    const configPath = resolvedOptions.configPath;
    if (typeof configPath !== "string" || configPath.trim().length === 0) fail("");
    filePath = resolve(rootPath, configPath);
  } else {
    filePath = resolve(rootPath, DEFAULT_CONFIG_PATH);
  }

  let content;
  try {
    content = readFileSync(filePath, "utf8");
  } catch {
    fail("");
  }

  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    fail("");
  }

  return validateConfig(parsed);
}

export const loadConfig = resolveConfig;

validatePresets();
