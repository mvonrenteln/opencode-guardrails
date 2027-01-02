import { readFileSync } from "node:fs";
import { posix, resolve, win32 } from "node:path";
import { globToRegExp } from "./glob.mjs";
import { FALLBACK, PRESETS } from "./presets.mjs";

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
  "localAccess",
]);

const RESOLVED_TOP_LEVEL_KEYS = new Set([
  "version",
  "sessions",
  "shell",
  "commands",
  "privacy",
  "models",
  "localAccess",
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
const LOCAL_ACCESS_KEYS = new Set(["models", "baseURL", "logRoots", "liveOrigins"]);

// Every legitimate JSON Pointer component: the known schema field names and
// array indices. Error pointers are sanitized with this set before they reach
// warning logs, so arbitrary configuration keys (arbitrary user input,
// possibly with control characters or secret-like names) can never be echoed.
const CONFIG_POINTER_COMPONENTS = new Set([
  ...TOP_LEVEL_KEYS,
  ...GROUP_KEYS.sessions,
  ...GROUP_KEYS.shell,
  ...GROUP_KEYS.commands,
  ...GROUP_KEYS.privacy,
  ...GROUP_KEYS.models,
  ...RUNNER_KEYS,
  ...LOCAL_HTTP_KEYS,
  ...SECRETS_KEYS,
  ...PROMPT_LEAK_KEYS,
  ...BINDING_KEYS,
  ...LOCAL_ACCESS_KEYS,
]);

export function sanitizeConfigPointer(pointer) {
  if (pointer === "") return "";
  const safe = [];
  for (const component of pointer.split("/").slice(1)) {
    if (!/^\d+$/.test(component) && !CONFIG_POINTER_COMPONENTS.has(component)) break;
    safe.push(component);
  }
  return safe.length === 0 ? "" : `/${safe.join("/")}`;
}

const LOCAL_MODEL_SEGMENT = "[^\\s/*?\\[\\]{}\\\\]+";
const LOCAL_MODEL_RE = new RegExp(`^${LOCAL_MODEL_SEGMENT}/${LOCAL_MODEL_SEGMENT}$`);
const PROTECTED_LOG_ROOT_RE =
  /(?:\.db(?:-(?:wal|shm|journal))?|\.sqlite3?(?:-(?:wal|shm|journal))?|\.env(?:\.[^/]*)?|\.pem|\.key|\.p12|\.pfx|\.kdbx|\.netrc|credentials?(?:\.[^/]*)?|secrets?(?:\.[^/]*)?|passwd|password|id_rsa|id_ed25519)$/;
const BASE_URL_PATHS = new Set(["", "/", "/v1", "/v1/"]);
const LIVE_ORIGIN_PATHS = new Set(["", "/"]);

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
    // An unknown key is arbitrary user input: it may contain control
    // characters or secret-like names, and error pointers end up in logs.
    // Never echo the key; report the violation at the nearest safe parent.
    if (!allowedKeys.has(key)) fail(pointer);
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

function isLoopbackIPv4(host) {
  const match = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(
    host,
  );
  if (!match) return false;
  for (let index = 1; index <= 4; index += 1) {
    if (Number(match[index]) > 255) return false;
  }
  return Number(match[1]) === 127;
}

function normalizeLoopbackUrl(value, pointer, allowedPaths) {
  const text = expectNonEmptyString(value, pointer);
  if (text !== text.trim()) fail(pointer);
  if (/[\u0000-\u0020\u007f\\?#@%]/.test(text)) fail(pointer);
  if (!/^http:\/\//i.test(text)) fail(pointer);
  const remainder = text.slice("http://".length);
  if (remainder.length === 0) fail(pointer);
  const slashIndex = remainder.indexOf("/");
  const authority = slashIndex === -1 ? remainder : remainder.slice(0, slashIndex);
  const rawPath = slashIndex === -1 ? "" : remainder.slice(slashIndex);
  if (authority.length === 0) fail(pointer);
  let portText;
  if (authority.startsWith("[")) {
    const match = /^\[[0-9A-Fa-f:.]+\]:([0-9]+)$/.exec(authority);
    if (!match) fail(pointer);
    portText = match[1];
  } else {
    const match = /^([^:]+):([0-9]+)$/.exec(authority);
    if (!match) fail(pointer);
    if (!isLoopbackIPv4(match[1])) fail(pointer);
    portText = match[2];
  }
  if (!/^[1-9]\d{0,4}$/.test(portText)) fail(pointer);
  const port = Number(portText);
  if (port > 65535) fail(pointer);
  let url;
  try {
    url = new URL(text);
  } catch {
    fail(pointer);
  }
  if (
    url.protocol !== "http:" ||
    url.username.length > 0 ||
    url.password.length > 0 ||
    url.search.length > 0 ||
    url.hash.length > 0
  ) {
    fail(pointer);
  }
  if (authority.startsWith("[")) {
    if (url.hostname !== "[::1]") fail(pointer);
  } else if (url.hostname !== authority.slice(0, authority.lastIndexOf(":"))) {
    fail(pointer);
  }
  if (!allowedPaths.has(rawPath)) fail(pointer);
  return text;
}

function normalizeLogRoot(value, pointer) {
  const text = expectNonEmptyString(value, pointer);
  if (text !== text.trim()) fail(pointer);
  if (/[\u0000-\u001f\u007f\\]/.test(text)) fail(pointer);
  if (!text.startsWith("/") || text.startsWith("//")) fail(pointer);
  if (/%(?:2e|2f|5c)/i.test(text)) fail(pointer);
  if (/[*?\[\]{}(!]/.test(text)) fail(pointer);
  const trimmed = text.endsWith("/") ? text.slice(0, -1) : text;
  if (trimmed.length === 0) fail(pointer);
  const segments = trimmed.split("/").slice(1);
  if (
    segments.length === 0 ||
    segments.some((segment) => segment === "" || segment === "." || segment === "..")
  ) {
    fail(pointer);
  }
  const basename = segments[segments.length - 1].toLowerCase();
  if (PROTECTED_LOG_ROOT_RE.test(basename)) fail(pointer);
  return text;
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

function normalizeLocalAccess(raw) {
  expectObject(raw, "/localAccess");
  checkKeys(raw, LOCAL_ACCESS_KEYS, "/localAccess");

  const modelsRaw = getField(raw, "models");
  if (modelsRaw === MISSING) fail("/localAccess/models");
  if (!Array.isArray(modelsRaw) || modelsRaw.length === 0) fail("/localAccess/models");
  const models = [];
  for (let index = 0; index < modelsRaw.length; index += 1) {
    const pointer = joinPointer("/localAccess/models", index);
    const model = expectNonEmptyString(modelsRaw[index], pointer);
    if (model !== model.trim() || !LOCAL_MODEL_RE.test(model)) fail(pointer);
    models.push(model);
  }

  const baseURLRaw = getField(raw, "baseURL");
  if (baseURLRaw === MISSING) fail("/localAccess/baseURL");
  const baseURL = normalizeLoopbackUrl(baseURLRaw, "/localAccess/baseURL", BASE_URL_PATHS);

  const logRootsRaw = getField(raw, "logRoots");
  if (logRootsRaw === MISSING) fail("/localAccess/logRoots");
  if (!Array.isArray(logRootsRaw) || logRootsRaw.length === 0) fail("/localAccess/logRoots");
  const logRoots = [];
  for (let index = 0; index < logRootsRaw.length; index += 1) {
    logRoots.push(normalizeLogRoot(logRootsRaw[index], joinPointer("/localAccess/logRoots", index)));
  }

  const liveOriginsRaw = getField(raw, "liveOrigins");
  if (liveOriginsRaw === MISSING) fail("/localAccess/liveOrigins");
  if (!Array.isArray(liveOriginsRaw) || liveOriginsRaw.length === 0) {
    fail("/localAccess/liveOrigins");
  }
  const liveOrigins = [];
  for (let index = 0; index < liveOriginsRaw.length; index += 1) {
    liveOrigins.push(
      normalizeLoopbackUrl(
        liveOriginsRaw[index],
        joinPointer("/localAccess/liveOrigins", index),
        LIVE_ORIGIN_PATHS,
      ),
    );
  }

  return { models, baseURL, logRoots, liveOrigins };
}

function normalizeResolved(raw) {
  expectObject(raw, "");
  if (raw.version !== 1) fail("/version");
  checkKeys(raw, RESOLVED_TOP_LEVEL_KEYS, "");

  const privacy = normalizePrivacy(getField(raw, "privacy"));
  const localAccessRaw = getField(raw, "localAccess");
  const localAccess = localAccessRaw === MISSING ? null : normalizeLocalAccess(localAccessRaw);
  if (localAccess !== null && !privacy.enabled) fail("/privacy/enabled");
  if (localAccess !== null && !privacy.promptLeak.enabled) fail("/privacy/promptLeak/enabled");
  if (localAccess !== null && !privacy.localHttp.enabled) fail("/privacy/localHttp/enabled");
  if (localAccess !== null && privacy.localHttp.allowedOrigins.length > 0) {
    fail("/privacy/localHttp/allowedOrigins");
  }

  const resolved = {
    version: 1,
    sessions: normalizeSessions(getField(raw, "sessions")),
    shell: normalizeShell(getField(raw, "shell")),
    commands: normalizeCommands(getField(raw, "commands")),
    privacy,
    models: normalizeModels(getField(raw, "models")),
  };
  if (localAccess !== null) setOwn(resolved, "localAccess", localAccess);
  return deepFreeze(resolved);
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

// Validated at module load like the presets, so a broken project configuration
// can always degrade to a working guardrail state instead of rejecting every
// tool call (which once deadlocked repair work).
const FALLBACK_CONFIG = validateConfig(FALLBACK);

export function loadFallbackConfig() {
  return FALLBACK_CONFIG;
}

validatePresets();
