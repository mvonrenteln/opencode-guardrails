import { realpathSync, statSync } from "node:fs";
import { basename, isAbsolute, resolve, sep } from "node:path";

import { globToRegExp } from "../glob.mjs";

export const LOG_ACCESS_DENIED = "LOG_ACCESS_DENIED";
export const LOG_ACCESS_RULES = Object.freeze({ denied: LOG_ACCESS_DENIED });

const realpathNative = realpathSync.native ?? realpathSync;

// Actual V2 tool argument names (see tools/guardrails-slimming/plugin):
// read { path, offset?, limit? }, grep { pattern, path, include? },
// glob { pattern, path? }. Any other key fails closed.
const ALLOWED_KEYS = {
  read: new Set(["path", "offset", "limit"]),
  grep: new Set(["pattern", "path", "include"]),
  glob: new Set(["pattern", "path"]),
};

// Narrow log filename allowlist: normal logs plus numeric/date rotation
// suffixes only (app.log, app.log.1, app.log.2026-01-01, app.txt.2).
const LOG_FILE_RE =
  /^[a-z0-9][a-z0-9._-]*\.(?:log|txt)(?:\.\d+|\.\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?|-\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?)?$/i;
// Same shape as a glob for the final filename segment (or grep `include`).
const LOG_GLOB_RE =
  /^(?:\*|[a-z0-9][a-z0-9._*-]*)\.(?:log|txt)(?:\.\d+|\.\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?|-\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?)?$/i;

// Sensitive filename stems are denied even when they look like log names
// (credentials.txt, secret.log), by real basename, by alias target, and by
// glob patterns that could expand to such a name.
const SENSITIVE_BASENAME_RE =
  /(credential|secret|password|passwd|pwd|token|api[-_]?key|private[-_]?key|access[-_]?key|client[-_]?secret)/i;
const SENSITIVE_SAMPLES = [
  "credentials.log",
  "credentials.txt",
  "secret.log",
  "secret.txt",
  "password.log",
  "passwd.log",
  "token.log",
  "my-secret.log",
  "api-key.log",
];

function deny() {
  throw new Error(LOG_ACCESS_DENIED);
}

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

function hasUnsafePathChars(value) {
  return (
    value.includes("\\") ||
    value.includes("\0") ||
    /%(?:2e|2f|5c)/i.test(value) ||
    /^[A-Za-z]:/.test(value) ||
    value.startsWith("//") ||
    /^file:/i.test(value)
  );
}

function realpathOrDeny(absolutePath) {
  try {
    return realpathNative(absolutePath);
  } catch {
    deny();
  }
}

function statOrDeny(realPath) {
  try {
    return statSync(realPath);
  } catch {
    deny();
  }
}

/**
 * A configured path is trusted only in its exact canonical form: the lexical
 * resolved path must equal its native realpath. Any symlink component (in
 * the root, a parent, or the entry itself, including a replaced target)
 * therefore denies — configure the real mount path directly instead.
 */
function canonicalConfigured(lexicalAbsolute) {
  const real = realpathOrDeny(lexicalAbsolute);
  if (real !== lexicalAbsolute) deny();
  return real;
}

function resolveRoots(root, logRoots) {
  if (!isNonEmptyString(root) || hasUnsafePathChars(root)) deny();
  if (!Array.isArray(logRoots) || logRoots.length === 0) deny();
  const realRoot = canonicalConfigured(resolve(root));
  if (!statOrDeny(realRoot).isDirectory()) deny();
  const roots = [];
  for (const entry of logRoots) {
    if (!isNonEmptyString(entry) || hasUnsafePathChars(entry) || /[*?[\]{}()]/.test(entry)) deny();
    const real = canonicalConfigured(resolve(realRoot, entry));
    if (!statOrDeny(real).isDirectory()) deny();
    if (real === sep || real === realRoot) deny();
    if (!roots.includes(real)) roots.push(real);
  }
  if (roots.length === 0) deny();
  return { realRoot, roots };
}

function isInsideOrEqual(child, parent) {
  return child === parent || (parent !== sep && child.startsWith(parent + sep));
}

function isStrictlyInside(file, dir) {
  return dir !== sep && file.startsWith(dir + sep);
}

function isSensitiveBasename(name) {
  return SENSITIVE_BASENAME_RE.test(String(name).toLowerCase());
}

/**
 * True when a filename glob could expand to a sensitive-stem log name.
 * Extension-only patterns "*.log"/"*.txt" are exempt: glob only lists names
 * inside an already trusted root, and reading any matched sensitive file is
 * denied again by the real-basename check in realLogFile.
 */
function globMatchesSensitive(segment) {
  if (segment === "*.log" || segment === "*.txt") return false;
  if (isSensitiveBasename(segment.replace(/[*?]/g, ""))) return true;
  let regex;
  try {
    regex = globToRegExp(segment);
  } catch {
    deny();
  }
  return SENSITIVE_SAMPLES.some((sample) => regex.test(sample));
}

/**
 * Exact absolute candidate for a tool path: no dot or empty segments (a
 * lexical resolve would misread `link/../file` when `link` is a symlink), so
 * the string checked here is the string the tool will traverse.
 */
function exactAbsolute(raw, canonicalBase) {
  if (!isNonEmptyString(raw) || hasUnsafePathChars(raw)) deny();
  const parts = raw.split("/");
  const start = raw.startsWith("/") ? 1 : 0;
  for (let index = start; index < parts.length; index += 1) {
    if (parts[index] === "" || parts[index] === "." || parts[index] === "..") deny();
  }
  return isAbsolute(raw) ? raw : `${canonicalBase}/${raw}`;
}

function realpathExact(absolutePath) {
  const real = realpathOrDeny(absolutePath);
  if (real !== absolutePath) deny();
  return real;
}

/**
 * An explicit existing regular log file at its exact canonical path: no
 * symlink components anywhere (roots, parents, or the file itself), strictly
 * inside a trusted log root, allowlisted and non-sensitive real basename.
 */
function realLogFile(absolutePath, roots) {
  const real = realpathExact(absolutePath);
  if (!statOrDeny(real).isFile()) deny();
  if (!roots.some((candidate) => isStrictlyInside(real, candidate))) deny();
  const name = basename(real);
  if (!LOG_FILE_RE.test(name) || isSensitiveBasename(name)) deny();
  return real;
}

function checkRead(input, realRoot, roots) {
  for (const key of ["offset", "limit"]) {
    if (input[key] !== undefined) {
      if (typeof input[key] !== "number" || !Number.isFinite(input[key]) || input[key] < 0) deny();
    }
  }
  realLogFile(exactAbsolute(input.path, realRoot), roots);
}

function checkGrep(input, realRoot, roots) {
  if (!isNonEmptyString(input.pattern)) deny();
  // Directory targets are denied: recursive grep below a root cannot be
  // proven to skip protected files or symlinked subtrees. `path` must name
  // one explicit log file; `include`, if present, must be an allowlisted
  // filename glob (or "*") that cannot expand to a sensitive-stem name.
  realLogFile(exactAbsolute(input.path, realRoot), roots);
  if (input.include !== undefined) {
    const include = input.include;
    if (!isNonEmptyString(include) || include.includes("/") || hasUnsafePathChars(include)) deny();
    if (include !== "*" && (!LOG_GLOB_RE.test(include) || globMatchesSensitive(include))) deny();
  }
}

function hasMeta(segment) {
  return segment.includes("*") || segment.includes("?");
}

function checkGlob(input, realRoot, roots) {
  if (!isNonEmptyString(input.pattern)) deny();
  const pattern = input.pattern;
  if (hasUnsafePathChars(pattern) || /[\[\]{}()!]/.test(pattern)) deny();

  let baseReal = realRoot;
  if (input.path !== undefined) {
    baseReal = realpathExact(exactAbsolute(input.path, realRoot));
    if (!statOrDeny(baseReal).isDirectory()) deny();
    if (!roots.some((candidate) => isInsideOrEqual(baseReal, candidate))) deny();
  }

  const absolute = isAbsolute(pattern);
  if (absolute && input.path !== undefined) deny();
  const parts = absolute ? pattern.split("/").slice(1) : pattern.split("/");
  if (parts.length === 0 || parts.some((part) => part === "" || part === "." || part === "..")) deny();

  const metaIndex = parts.findIndex(hasMeta);
  if (metaIndex === -1) {
    // Literal pattern: must name one explicit existing log file at its
    // exact canonical path.
    const abs = absolute ? `/${parts.join("/")}` : `${baseReal}/${parts.join("/")}`;
    realLogFile(abs, roots);
    return;
  }

  // Meta pattern: only the final filename segment may carry `*`/`?`, and it
  // must match the narrow log glob allowlist without being able to expand
  // to a sensitive-stem name. `**`, meta directory segments and everything
  // after a meta segment are denied.
  if (metaIndex !== parts.length - 1) deny();
  const final = parts[parts.length - 1];
  if (!LOG_GLOB_RE.test(final) || globMatchesSensitive(final)) deny();

  const prefix = parts.slice(0, metaIndex);
  const prefixAbs =
    prefix.length === 0 ? (absolute ? sep : baseReal) : absolute ? `/${prefix.join("/")}` : `${baseReal}/${prefix.join("/")}`;
  const realPrefix = realpathExact(prefixAbs);
  if (!statOrDeny(realPrefix).isDirectory()) deny();
  if (!roots.some((candidate) => isInsideOrEqual(realPrefix, candidate))) deny();
}

/**
 * Fail-closed scope check for a caller that has already verified the
 * log-analyst identity. Contract (actual V2 argument names):
 * read { path, offset?, limit? }, grep { pattern, path, include? },
 * glob { pattern, path? } — strict key allowlists, every other shape denies
 * with the constant LOG_ACCESS_DENIED (no input values are echoed).
 *
 * Trust is anchored in exact canonical paths only: the configured project
 * root and every configured log root must satisfy
 * nativeRealpath(resolve(configured)) === resolve(configured), so any
 * symlink component (root, parent, or entry, including a replaced target)
 * denies — configure the real mount path directly. Tool paths must be clean
 * (no dot/empty segments) and must likewise equal their native realpath, so
 * no alias or symlinked parent can substitute a different file. read/grep
 * must name one explicit existing regular file strictly inside a trusted
 * root with a narrow, non-sensitive log basename; directory targets are
 * denied. glob is allowed only for a literal log file or a pattern whose
 * literal prefix is an exact canonical directory inside a trusted root and
 * whose single final filename segment matches the log glob allowlist
 * without being able to expand to a sensitive-stem name. The check is
 * point-in-time: it cannot prevent a replacement racing the tool execution
 * after the check has passed.
 */
export function checkLogAccess(event, root, logRoots) {
  if (!isRecord(event)) deny();
  if ("agent" in event && event.agent !== undefined && event.agent !== "log-analyst") deny();
  const tool = typeof event.tool === "string" ? event.tool.trim().toLowerCase() : "";
  if (!Object.hasOwn(ALLOWED_KEYS, tool)) deny();
  if (!isRecord(event.input)) deny();
  const input = event.input;
  for (const key of Object.keys(input)) {
    if (!ALLOWED_KEYS[tool].has(key)) deny();
  }
  const { realRoot, roots } = resolveRoots(root, logRoots);
  if (tool === "read") checkRead(input, realRoot, roots);
  else if (tool === "grep") checkGrep(input, realRoot, roots);
  else checkGlob(input, realRoot, roots);
  return undefined;
}
