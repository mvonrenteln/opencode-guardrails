import { realpathSync, statSync } from "node:fs";
import { basename, resolve, sep } from "node:path";

export const LOG_ACCESS_DENIED = "LOG_ACCESS_DENIED";
export const LOG_ACCESS_RULES = Object.freeze({ denied: LOG_ACCESS_DENIED });

const realpathNative = realpathSync.native ?? realpathSync;
// Narrow log allowlist: normal logs plus numeric/date rotation suffixes.
const LOG_FILE_RE =
  /^[a-z0-9][a-z0-9._-]*\.(?:log|txt)(?:\.\d+|\.\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?|-\d{4}-\d{2}-\d{2}(?:-\d{2}-\d{2}-\d{2})?)?$/i;
// Sensitive stems deny even with a log-like name (credentials.txt, secret.log).
const SENSITIVE_RE =
  /(credential|secret|password|passwd|pwd|token|api[-_]?key|private[-_]?key|access[-_]?key|client[-_]?secret)/i;

function deny() { throw new Error(LOG_ACCESS_DENIED); }
function isRecord(v) { return typeof v === "object" && v !== null && !Array.isArray(v); }
function isNonEmptyString(v) { return typeof v === "string" && v.length > 0; }
function hasUnsafePathChars(v) {
  return v.includes("\\") || v.includes("\0") || /%(?:2e|2f|5c)/i.test(v) ||
    /^[A-Za-z]:/.test(v) || v.startsWith("//") || /^file:/i.test(v);
}
function realpathOrDeny(p) { try { return realpathNative(p); } catch { deny(); } }
function statOrDeny(p) { try { return statSync(p); } catch { deny(); } }
// Trusted only in exact canonical form: native realpath must equal the
// lexical resolved path, so any symlink component (root swap included) denies.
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
    if (!statOrDeny(real).isDirectory() || real === sep || real === realRoot) deny();
    if (!roots.includes(real)) roots.push(real);
  }
  if (roots.length === 0) deny();
  return { realRoot, roots };
}
// Clean exact candidate: no dot/empty segments, so the checked string is
// the string the tool traverses (no lexical `link/../file` misreading).
function exactAbsolute(raw, canonicalBase) {
  if (!isNonEmptyString(raw) || hasUnsafePathChars(raw)) deny();
  const parts = raw.split("/");
  for (let i = raw.startsWith("/") ? 1 : 0; i < parts.length; i += 1) {
    if (parts[i] === "" || parts[i] === "." || parts[i] === "..") deny();
  }
  return raw.startsWith("/") ? raw : `${canonicalBase}/${raw}`;
}
function realLogFile(absolutePath, roots) {
  const real = realpathOrDeny(absolutePath);
  if (real !== absolutePath) deny(); // any symlink component denies
  if (!statOrDeny(real).isFile()) deny();
  if (!roots.some((dir) => real.startsWith(dir + sep))) deny();
  const name = basename(real);
  if (!LOG_FILE_RE.test(name) || SENSITIVE_RE.test(name.toLowerCase())) deny();
}

/**
 * Fail-closed check, called only after verified log-analyst identity. Final
 * architecture uses no native glob/grep: the private local_diagnosis adapter
 * lists logs itself and validates each entry through this read policy. Only
 * V2 read {path} is accepted; `path` must be an existing regular file at its
 * exact canonical path strictly inside a trusted root (configure the real
 * mount; symlink roots/parents and replaced targets deny). Point-in-time
 * check: replacements racing tool execution afterwards are out of scope.
 */
export function checkLogAccess(event, root, logRoots) {
  if (!isRecord(event)) deny();
  if ("agent" in event && event.agent !== undefined && event.agent !== "log-analyst") deny();
  if (typeof event.tool !== "string" || event.tool.trim().toLowerCase() !== "read") deny();
  if (!isRecord(event.input)) deny();
  for (const key of Object.keys(event.input)) {
    if (key !== "path") deny();
  }
  const { realRoot, roots } = resolveRoots(root, logRoots);
  realLogFile(exactAbsolute(event.input.path, realRoot), roots);
  return undefined;
}
