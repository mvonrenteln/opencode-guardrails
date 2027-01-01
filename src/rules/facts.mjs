import { checkPrivacy } from "./privacy.mjs";

/**
 * Fail-closed filter for untrusted specialist reports passed to the parent.
 *
 * Contract: `value` must be a JSON string decoding to an object with only the
 * keys `facts` (string, required), `incomplete` (boolean, optional),
 * `restoration` ("none" | "restored" | "pending" | "unknown", optional), and
 * `residual` (object, optional, live-tester only, shape below). `role` must
 * be exactly "log-analyst" or "live-tester". The log analyst has no
 * restoration workflow, so its restoration status is always "none" and any
 * supplied restoration/residual is ignored and marks the report incomplete.
 *
 * The return value always has the shape
 * `{ facts, incomplete, restoration, residual }` where residual is
 * `{ kind, count }`: kind names the kind of un-restored write and must be in
 * RESIDUAL_KINDS ("favorite", "tag", "rating", "collection", "setting",
 * "other", "unknown"), and count is its scope as a positive integer in
 * [1, 1_000_000], or null when the scope is unknown. Residual is retained
 * from its own validated field only while restoration is "pending"; with
 * restoration "none" or "restored" nothing remains pending, and with
 * "unknown" a claimed scope is not trusted, so both cases return the safe
 * default `{ kind: "unknown", count: null }` (a supplied residual then also
 * marks the report incomplete). While pending, a missing residual marks the
 * report incomplete, and kind and count are validated per field: an
 * invalid kind becomes "unknown" and a missing, non-positive, non-integer,
 * out-of-range, or null count becomes null (never a misleading zero); both
 * mark the report incomplete. A non-object residual or one with unexpected
 * keys resets both fields to the default.
 *
 * `restoration` and `residual` are read from their own fields before `facts`
 * is filtered and are never derived from the facts text, so filtering cannot
 * lose them. Any unexpected key, a non-string `facts`, or an
 * unparseable/oversized input voids the facts (constant empty fallback)
 * while valid restoration/residual values are still returned; a missing or
 * invalid restoration becomes "unknown". The function never throws and
 * never echoes input in errors or fallback text.
 *
 * Limits: filtering is heuristic and whole-string based, not a semantic
 * guarantee. Any sensitive hit discards the entire facts string (no partial
 * retention), so continuation lines or follow-up sentences after a label
 * such as `Password:` or `Title:` cannot leak. Conversely, unlabeled
 * titles or names without paths, handles, IDs, quoted spans, or other
 * markers, and novel secret formats, may pass when nothing else hits.
 * Legitimate text containing URLs, timestamps with loggers, long IDs, or
 * long quoted text is discarded and reported via `incomplete: true`.
 * Duplicate JSON keys follow JSON.parse last-wins semantics; the winning
 * facts text is still filtered.
 */

const MAX_INPUT_LENGTH = 32_768;
const ROLES = new Set(["log-analyst", "live-tester"]);
const ALLOWED_KEYS = new Set(["facts", "incomplete", "residual", "restoration"]);
const RESTORATION_VALUES = new Set(["none", "restored", "pending", "unknown"]);
const RESIDUAL_KINDS = new Set([
  "favorite", "tag", "rating", "collection", "setting", "other", "unknown",
]);
const MAX_RESIDUAL_COUNT = 1_000_000;
const PROTECTED_COMPONENTS = new Set(["channel", "channels", "log", "logs"]);
const BLOCKED_EXTENSIONS = new Set([
  "avi", "crt", "csv", "db", "doc", "docx", "env", "gif", "gz", "html", "htm",
  "jpeg", "jpg", "json", "key", "log", "mkv", "mov", "mp3", "mp4", "ogg",
  "pdf", "pem", "png", "ppt", "pptx", "sqlite", "sqlite3", "svg", "tar",
  "txt", "wav", "webm", "webp", "xls", "xlsx", "xml", "zip",
]);

const CONTROL_CHARS =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\uFEFF]/;
const LEAK_PATTERNS = [
  /\bdata:[^\s,]*,[^\s]*/i,
  /\b[a-z][a-z0-9+.-]*:\/\//i,
  /\bwww\.[^\s]+/i,
  /[\w.+-]+@[a-z0-9.-]+\.[a-z]{2,}/i,
  /@[\p{L}\p{N}_][\p{L}\p{N}._-]{1,}/u,
  /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/,
  /\b(?:user(?:name)?|benutzer(?:name)?|channel|kanal|author|autor|creator|ersteller|title|titel|caption|description|beschreibung|filename|dateiname|file\s*name|path|pfad|url|uri|href|email|media|video|post)(?:[\s_-]+(?:id|name))?[\s_-]*[:=]/i,
  /\b[a-z][a-z0-9_-]*[_-]id\b\s*[:=]/i,
  /\btitled\b/i,
  /\b(?:[a-z][a-z0-9_-]*?[_-])?(?:access[_-]?token|auth[_-]?token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|password|passwort|passwd|pwd|secret|geheimnis|token|session(?:[_-]?id)?|cookie|authorization|set-cookie)\b["']?\s*[:=]/i,
  /\battachment\s*(?:file\s*)?[:=]/i,
  /\bBearer\s+\S+/i,
  /\bBasic\s+[A-Za-z0-9+/=]{8,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i,
  /\b[0-9a-f]{32,}\b/i,
  /\b(?=[A-Za-z0-9_-]{24,}\b)(?=.*\d)(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9_-]+\b/,
  /"\s*[A-Za-z_][\w-]*\s*"\s*:/,
  /\{\s*"/,
  /<\/?[A-Za-z][^>\n]*>/,
  /!\[[^\]]*\]\([^)]*\)/,
  /\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[^\s"]+\s+HTTP\/\d/i,
  /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:\[[^\]]*\]\s*)?[A-Za-z_][\w.-]*\.[A-Za-z_][\w.-]*\b/,
];

function defaultResidual() {
  return { kind: "unknown", count: null };
}

function fallback(restoration = "unknown") {
  return { facts: "", incomplete: true, restoration, residual: defaultResidual() };
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function isBlockedFilename(token) {
  const match = /\.([A-Za-z0-9]{2,5})$/.exec(token);
  if (!match || match.index === 0) return false;
  return BLOCKED_EXTENSIONS.has(match[1].toLowerCase());
}

function tokenIsLeaky(rawToken) {
  const token = rawToken.replace(/^["'`([{<]+/, "").replace(/["'`)\]})>.,;!?]+$/, "");
  if (!token) return false;
  if (token.includes("\\") && /[A-Za-z]/.test(token)) return true;
  if (token.startsWith(".env")) return true;
  if (isBlockedFilename(token)) return true;
  if (!token.includes("/")) return false;
  if (
    /^[A-Za-z]:\//.test(token) ||
    token.startsWith("/") ||
    token.startsWith("./") ||
    token.startsWith("../") ||
    token.startsWith("~/")
  ) {
    return true;
  }
  const segments = token.split("/").filter(Boolean);
  if (segments.length === 0) return false;
  // Pure numbers and percentile-style shorthands (p50/p95/p99) are metrics, not paths.
  if (segments.every((segment) => /^[a-z]?\d+$/i.test(segment))) return false;
  if (segments.length >= 3) return true;
  if (segments.length === 2) {
    if (token.includes("@")) return true;
    if (segments.every((segment) => /^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+$/.test(segment))) return true;
    if (segments.some((segment) => PROTECTED_COMPONENTS.has(segment.toLowerCase()))) return true;
    if (segments.some((segment) => isBlockedFilename(segment))) return true;
    if (segments.some((s) => s.length >= 18 && /\d/.test(s) && /[A-Za-z]/.test(s))) return true;
  }
  return false;
}

function textIsLeaky(text) {
  if (CONTROL_CHARS.test(text)) return true;
  try {
    checkPrivacy("subagent", { prompt: text }, ".", undefined);
  } catch {
    return true;
  }
  if (LEAK_PATTERNS.some((pattern) => pattern.test(text))) return true;
  for (const match of text.matchAll(/["“]([^"”]{2,}?)["”]/g)) {
    if (match[1].trim().split(/\s+/).length >= 5) return true;
  }
  return text.split(/\s+/).some(tokenIsLeaky);
}

function extractResidual(parsed, role, restorationValue) {
  if (role !== "live-tester") {
    return { value: defaultResidual(), invalid: hasOwn(parsed, "residual") };
  }
  if (!hasOwn(parsed, "residual")) {
    return { value: defaultResidual(), invalid: restorationValue === "pending" };
  }
  if (restorationValue !== "pending") {
    return { value: defaultResidual(), invalid: true };
  }
  const raw = parsed.residual;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { value: defaultResidual(), invalid: true };
  }
  if (Object.keys(raw).some((key) => key !== "kind" && key !== "count")) {
    return { value: defaultResidual(), invalid: true };
  }
  const kindValid = RESIDUAL_KINDS.has(raw.kind);
  const countValid =
    Number.isInteger(raw.count) && raw.count >= 1 && raw.count <= MAX_RESIDUAL_COUNT;
  return {
    value: {
      kind: kindValid ? raw.kind : "unknown",
      count: countValid ? raw.count : null,
    },
    invalid: !kindValid || !countValid,
  };
}

function extractRestoration(parsed, role) {
  if (role === "log-analyst") {
    return { value: "none", invalid: hasOwn(parsed, "restoration") };
  }
  if (!hasOwn(parsed, "restoration")) return { value: "unknown", invalid: true };
  const value = parsed.restoration;
  return RESTORATION_VALUES.has(value)
    ? { value, invalid: false }
    : { value: "unknown", invalid: true };
}

function filterInner(value, role) {
  const normalizedRole = typeof role === "string" ? role.trim().toLowerCase() : "";
  if (!ROLES.has(normalizedRole)) return fallback();
  if (typeof value !== "string" || value.length > MAX_INPUT_LENGTH) return fallback();

  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch {
    return fallback();
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return fallback();

  const restoration = extractRestoration(parsed, normalizedRole);
  const residual = extractResidual(parsed, normalizedRole, restoration.value);
  const hasUnexpectedKey = Object.keys(parsed).some((key) => !ALLOWED_KEYS.has(key));
  if (hasUnexpectedKey || typeof parsed.facts !== "string") {
    return { facts: "", incomplete: true, restoration: restoration.value, residual: residual.value };
  }

  const leaky = textIsLeaky(parsed.facts);
  const incompleteTypeInvalid = hasOwn(parsed, "incomplete") && typeof parsed.incomplete !== "boolean";
  return {
    facts: leaky ? "" : parsed.facts,
    incomplete:
      parsed.incomplete === true ||
      incompleteTypeInvalid ||
      leaky ||
      restoration.invalid ||
      residual.invalid,
    restoration: restoration.value,
    residual: residual.value,
  };
}

/**
 * Filter an untrusted specialist JSON report. Never throws; malformed input
 * returns the constant safe fallback with `incomplete: true`.
 */
export function filterFacts(value, role) {
  try {
    return filterInner(value, role);
  } catch {
    return fallback();
  }
}
