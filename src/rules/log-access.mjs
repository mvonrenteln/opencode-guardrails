import { lstatSync, readlinkSync } from "node:fs";

import { globToRegExp } from "../glob.mjs";

export const LOG_ACCESS_DENIED = "LOG_ACCESS_DENIED";
export const LOG_ACCESS_RULES = Object.freeze({ denied: LOG_ACCESS_DENIED });

const TOOLS = new Set(["read", "grep", "glob"]);
const ALLOWED_KEYS = {
  read: new Set(["filePath", "offset", "limit"]),
  grep: new Set(["pattern", "path", "include"]),
  glob: new Set(["pattern", "path"]),
};
const PROTECTED_RE =
  /(?:\.db(?:-(?:wal|shm|journal))?|\.sqlite3?(?:-(?:wal|shm|journal))?|\.env(?:\.[^/]*)?|\.pem|\.key|\.p12|\.pfx|\.kdbx|\.netrc|credentials?(?:\.[^/]*)?|secrets?(?:\.[^/]*)?|passwd|password|id_rsa|id_ed25519)$/;
const PROTECTED_SAMPLES = [
  "data.db",
  "data.db-wal",
  "data.sqlite",
  "data.sqlite3",
  "data.sqlite-wal",
  ".env",
  ".env.local",
  "cert.pem",
  "api.key",
  "id_rsa",
  "credentials",
  "credentials.json",
  "secret.txt",
  "x.p12",
  ".netrc",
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

function isProtectedName(name) {
  const trimmed = String(name).replace(/[. ]+$/, "").toLowerCase();
  return trimmed.length > 0 && PROTECTED_RE.test(trimmed);
}

function segmentOverlapsProtected(segment) {
  if (segment === "*" || segment === "**") return false;
  if (isProtectedName(segment.replace(/[*?]/g, ""))) return true;
  let regex;
  try {
    regex = globToRegExp(segment);
  } catch {
    deny();
  }
  return PROTECTED_SAMPLES.some((sample) => regex.test(sample));
}

/**
 * Canonicalize an absolute path by walking components and expanding symlinks
 * inline, so ".." resolves against the real target directory. Components that
 * do not exist yet stay lexical. Expansion loops fail closed.
 */
function canonicalize(absolutePath) {
  const stack = [];
  const queue = absolutePath.split("/").filter((part) => part.length > 0);
  let expansions = 0;
  while (queue.length > 0) {
    const component = queue.shift();
    if (component === ".") continue;
    if (component === "..") {
      stack.pop();
      continue;
    }
    stack.push(component);
    const current = `/${stack.join("/")}`;
    let stats;
    try {
      stats = lstatSync(current);
    } catch {
      continue;
    }
    if (!stats.isSymbolicLink()) continue;
    expansions += 1;
    if (expansions > 40) deny();
    let linkTarget;
    try {
      linkTarget = readlinkSync(current);
    } catch {
      deny();
    }
    if (typeof linkTarget !== "string" || linkTarget.length === 0 || hasUnsafePathChars(linkTarget)) deny();
    const linkParts = linkTarget.split("/").filter((part) => part.length > 0);
    stack.pop();
    if (linkTarget.startsWith("/")) stack.length = 0;
    queue.unshift(...linkParts);
  }
  return stack.length === 0 ? "/" : `/${stack.join("/")}`;
}

function toAbsolute(raw, canonicalBase) {
  return raw.startsWith("/") ? raw : `${canonicalBase}/${raw}`;
}

function isInside(child, parent) {
  if (parent === "/") return true;
  return child === parent || child.startsWith(`${parent}/`);
}

function inAnyRoot(canonical, roots) {
  return roots.some((candidate) => isInside(canonical, candidate));
}

function basenameOf(canonical) {
  return canonical.slice(canonical.lastIndexOf("/") + 1);
}

function resolveTrustedRoots(root, logRoots) {
  if (!isNonEmptyString(root) || hasUnsafePathChars(root)) deny();
  if (!Array.isArray(logRoots) || logRoots.length === 0) deny();
  const canonicalRoot = canonicalize(root.startsWith("/") ? root : `${process.cwd()}/${root}`);
  const roots = [];
  for (const entry of logRoots) {
    if (!isNonEmptyString(entry) || hasUnsafePathChars(entry) || /[*?[\]{(!]/.test(entry)) deny();
    const canonical = canonicalize(toAbsolute(entry, canonicalRoot));
    if (canonical === "/" || canonical === canonicalRoot) deny();
    if (isProtectedName(basenameOf(canonical))) deny();
    if (!roots.includes(canonical)) roots.push(canonical);
  }
  if (roots.length === 0) deny();
  return { canonicalRoot, roots };
}

function canonicalTarget(raw, canonicalBase, roots) {
  if (!isNonEmptyString(raw) || hasUnsafePathChars(raw)) deny();
  const canonical = canonicalize(toAbsolute(raw, canonicalBase));
  if (!inAnyRoot(canonical, roots)) deny();
  return canonical;
}

function checkRead(input, canonicalRoot, roots) {
  if (!isNonEmptyString(input.filePath)) deny();
  for (const key of ["offset", "limit"]) {
    if (key in input && input[key] !== undefined) {
      if (typeof input[key] !== "number" || !Number.isFinite(input[key]) || input[key] < 0) deny();
    }
  }
  const canonical = canonicalTarget(input.filePath, canonicalRoot, roots);
  if (isProtectedName(basenameOf(canonical))) deny();
}

function checkGrep(input, canonicalRoot, roots) {
  if (!isNonEmptyString(input.pattern)) deny();
  if (!isNonEmptyString(input.path)) deny();
  const canonical = canonicalTarget(input.path, canonicalRoot, roots);
  if (isProtectedName(basenameOf(canonical))) deny();
  if (input.include !== undefined) {
    const include = input.include;
    if (!isNonEmptyString(include) || include.includes("/") || /[\[\]{(!]/.test(include)) deny();
    if (hasUnsafePathChars(include)) deny();
    try {
      globToRegExp(include);
    } catch {
      deny();
    }
    if (segmentOverlapsProtected(include)) deny();
  }
}

function hasMeta(segment) {
  return /[*?]/.test(segment);
}

function checkGlob(input, canonicalRoot, roots) {
  if (!isNonEmptyString(input.pattern)) deny();
  const pattern = input.pattern;
  if (hasUnsafePathChars(pattern) || /[\[\]{(!]/.test(pattern)) deny();
  try {
    globToRegExp(pattern);
  } catch {
    deny();
  }

  let base = canonicalRoot;
  if (input.path !== undefined) {
    if (!isNonEmptyString(input.path)) deny();
    base = canonicalTarget(input.path, canonicalRoot, roots);
  }

  const absolute = pattern.startsWith("/");
  const segments = pattern.split("/").filter((segment) => segment.length > 0);
  if (segments.length === 0) deny();
  const metaIndex = segments.findIndex(hasMeta);
  if (metaIndex !== -1 && segments.slice(metaIndex).includes("..")) deny();

  const literalPrefix = metaIndex === -1 ? segments : segments.slice(0, metaIndex);
  for (const segment of literalPrefix) {
    if (segment !== "." && segment !== ".." && isProtectedName(segment)) deny();
  }
  const prefixAbsolute = absolute
    ? `/${literalPrefix.join("/")}`
    : literalPrefix.length === 0
      ? base
      : toAbsolute(literalPrefix.join("/"), base);
  const canonicalPrefix = canonicalize(prefixAbsolute);
  if (!inAnyRoot(canonicalPrefix, roots)) deny();

  const last = segments[segments.length - 1];
  if (segmentOverlapsProtected(last)) deny();
}

/**
 * Fail-closed scope check for a caller that has already verified the
 * log-analyst identity. Only read/grep/glob with canonical V2 argument names
 * confined to the explicit trusted logRoots pass; every other input throws
 * LOG_ACCESS_DENIED without echoing any value. No directory scans are made:
 * only the named path (read/grep) or the literal glob prefix is canonicalized.
 * Recursive grep/glob below a trusted root therefore relies on the tool not
 * following symlinks below that root (the ripgrep default); character-class,
 * brace and extglob patterns are rejected instead of being approximated.
 */
export function checkLogAccess(event, root, logRoots) {
  if (!isRecord(event)) deny();
  if ("agent" in event && event.agent !== undefined && event.agent !== "log-analyst") deny();
  const tool = typeof event.tool === "string" ? event.tool.trim().toLowerCase() : "";
  if (!TOOLS.has(tool)) deny();
  if (!isRecord(event.input)) deny();
  const input = event.input;
  for (const key of Object.keys(input)) {
    if (!ALLOWED_KEYS[tool].has(key)) deny();
  }
  const { canonicalRoot, roots } = resolveTrustedRoots(root, logRoots);
  if (tool === "read") checkRead(input, canonicalRoot, roots);
  else if (tool === "grep") checkGrep(input, canonicalRoot, roots);
  else checkGlob(input, canonicalRoot, roots);
  return undefined;
}
