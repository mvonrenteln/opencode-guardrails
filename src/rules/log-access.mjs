import { realpathSync, statSync } from "node:fs";
import { basename, isAbsolute, resolve, sep } from "node:path";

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
// Everything else (databases, secrets, markdown, executables) is denied.
const LOG_FILE_RE =
  /^[a-z0-9][a-z0-9._-]*\.(?:log|txt)(?:\.\d+|\.\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?|-\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?)?$/i;
// Same shape as a glob for the final filename segment (or grep `include`).
const LOG_GLOB_RE =
  /^(?:\*|[a-z0-9][a-z0-9._*-]*)\.(?:log|txt)(?:\.\d+|\.\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?|-\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?)?$/i;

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

function isInsideOrEqual(child, parent) {
  return child === parent || (parent !== sep && child.startsWith(parent + sep));
}

function isStrictlyInside(file, dir) {
  return dir !== sep && file.startsWith(dir + sep);
}

/**
 * Resolve the project root and trusted log roots. Every path must exist and
 * canonicalize via the native realpath; roots must be directories, must not
 * be the filesystem root or the project root itself. Any failure denies.
 */
function resolveRoots(root, logRoots) {
  if (!isNonEmptyString(root) || hasUnsafePathChars(root)) deny();
  if (!Array.isArray(logRoots) || logRoots.length === 0) deny();
  const realRoot = realpathOrDeny(resolve(root));
  if (!statOrDeny(realRoot).isDirectory()) deny();
  const roots = [];
  for (const entry of logRoots) {
    if (!isNonEmptyString(entry) || hasUnsafePathChars(entry) || /[*?[\]{}()]/.test(entry)) deny();
    const real = realpathOrDeny(resolve(realRoot, entry));
    if (!statOrDeny(real).isDirectory()) deny();
    if (real === sep || real === realRoot) deny();
    if (!roots.includes(real)) roots.push(real);
  }
  if (roots.length === 0) deny();
  return { realRoot, roots };
}

/**
 * An explicit existing regular log file: native-realpath-resolved, strictly
 * inside a trusted log root, with an allowlisted real basename. Nonexistent
 * paths, directories, symlink loops, alias escapes and non-log names deny.
 */
function realLogFile(absolutePath, roots) {
  const real = realpathOrDeny(absolutePath);
  if (!statOrDeny(real).isFile()) deny();
  if (!roots.some((candidate) => isStrictlyInside(real, candidate))) deny();
  if (!LOG_FILE_RE.test(basename(real))) deny();
  return real;
}

function targetPath(raw, realRoot) {
  if (!isNonEmptyString(raw) || hasUnsafePathChars(raw)) deny();
  return resolve(realRoot, raw);
}

function checkRead(input, realRoot, roots) {
  for (const key of ["offset", "limit"]) {
    if (input[key] !== undefined) {
      if (typeof input[key] !== "number" || !Number.isFinite(input[key]) || input[key] < 0) deny();
    }
  }
  realLogFile(targetPath(input.path, realRoot), roots);
}

function checkGrep(input, realRoot, roots) {
  if (!isNonEmptyString(input.pattern)) deny();
  // Directory targets are denied: recursive grep below a root cannot be
  // proven to skip protected files or symlinked subtrees. `path` must name
  // one explicit log file; `include`, if present, must be an allowlisted
  // filename glob (or "*").
  realLogFile(targetPath(input.path, realRoot), roots);
  if (input.include !== undefined) {
    const include = input.include;
    if (!isNonEmptyString(include) || include.includes("/") || hasUnsafePathChars(include)) deny();
    if (include !== "*" && !LOG_GLOB_RE.test(include)) deny();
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
    const rawBase = targetPath(input.path, realRoot);
    baseReal = realpathOrDeny(rawBase);
    if (!statOrDeny(baseReal).isDirectory()) deny();
    if (!roots.some((candidate) => isInsideOrEqual(baseReal, candidate))) deny();
  }

  const absolute = isAbsolute(pattern);
  if (absolute && input.path !== undefined) deny();
  const segments = pattern.split("/");
  const parts = absolute ? segments.slice(1) : segments;
  if (parts.length === 0 || parts.some((part) => part === "" || part === "." || part === "..")) deny();

  const metaIndex = parts.findIndex(hasMeta);
  if (metaIndex === -1) {
    // Literal pattern: must name one explicit existing log file.
    const abs = absolute ? `/${parts.join("/")}` : resolve(baseReal, parts.join("/"));
    realLogFile(abs, roots);
    return;
  }

  // Meta pattern: only the final filename segment may carry `*`/`?`, and it
  // must match the narrow log glob allowlist. `**`, meta directory segments
  // and everything after a meta segment are denied because their expansion
  // cannot be proven to stay inside the roots (symlink subtrees included).
  if (metaIndex !== parts.length - 1) deny();
  if (!LOG_GLOB_RE.test(parts[parts.length - 1])) deny();

  const prefix = parts.slice(0, metaIndex);
  const prefixAbs =
    prefix.length === 0 ? (absolute ? sep : baseReal) : absolute ? `/${prefix.join("/")}` : resolve(baseReal, prefix.join("/"));
  const realPrefix = realpathOrDeny(prefixAbs);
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
 * Safety is proven, not assumed: all resolution uses the native
 * realpathSync.native and fails closed on any error (missing paths and
 * symlink loops included). read/grep must name an explicit existing regular
 * file strictly inside a trusted log root whose real basename matches the
 * narrow log allowlist; directory targets (listings and recursive search)
 * are denied. glob is allowed only for a literal log file or a pattern whose
 * literal prefix realpaths to a directory inside a trusted root and whose
 * single final filename segment matches the log glob allowlist.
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
