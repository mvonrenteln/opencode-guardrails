import { checkPrivacy } from "./privacy.mjs";

/**
 * Fail-closed filter for untrusted specialist reports passed to the parent.
 *
 * Contract: `value` must be a JSON string decoding to an object with only the
 * keys `facts` (string, required), `incomplete` (boolean, optional), and
 * `restoration` ("none" | "restored" | "pending" | "unknown", optional).
 * `role` must be exactly "log-analyst" or "live-tester". The log analyst has
 * no restoration workflow, so its restoration status is always "none".
 *
 * `restoration` is read from its own field before `facts` is filtered and is
 * never derived from the facts text, so filtering cannot lose it. Any
 * unexpected key, a non-string `facts`, or an unparseable/oversized input
 * voids the facts (constant empty fallback) while a valid restoration value
 * is still returned; a missing or invalid one becomes "unknown". The
 * function never throws and never echoes input in errors or fallback text.
 *
 * Limits: filtering is heuristic and sentence-based, not a semantic
 * guarantee. Unlabeled titles or names without paths, handles, IDs, quoted
 * spans, or other markers, and novel secret formats, may pass. Conversely,
 * legitimate sentences containing URLs, timestamps with loggers, long IDs,
 * or long quoted text are dropped and reported via `incomplete: true`.
 * Duplicate JSON keys follow JSON.parse last-wins semantics; the winning
 * facts text is still filtered.
 */

const MAX_INPUT_LENGTH = 32_768;
const ROLES = new Set(["log-analyst", "live-tester"]);
const ALLOWED_KEYS = new Set(["facts", "incomplete", "restoration"]);
const RESTORATION_VALUES = new Set(["none", "restored", "pending", "unknown"]);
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
  /\b(?:user(?:name)?|benutzer(?:name)?|channel|kanal|author|autor|creator|ersteller|title|titel|caption|description|beschreibung|filename|dateiname|file\s*name|path|pfad|url|uri|href|email|media(?:[_-]?id)?|video(?:[_-]?id)?|post(?:[_-]?id)?)\s*(?:id|name)?\s*[:=]/i,
  /\btitled\b/i,
  /\b(?:password|passwort|passwd|pwd|secret|geheimnis|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|session(?:[_-]?id)?|cookie|authorization|auth[_-]?token|set-cookie)\b["']?\s*[:=]/i,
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

function fallback(restoration = "unknown") {
  return { facts: "", incomplete: true, restoration };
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
  if (segments.every((segment) => /^[\d.,%]+$/.test(segment))) return false;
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

function sentenceIsLeaky(sentence) {
  if (CONTROL_CHARS.test(sentence)) return true;
  try {
    checkPrivacy("subagent", { prompt: sentence }, ".", undefined);
  } catch {
    return true;
  }
  if (LEAK_PATTERNS.some((pattern) => pattern.test(sentence))) return true;
  for (const match of sentence.matchAll(/["“]([^"”\n]{2,}?)["”]/g)) {
    if (match[1].trim().split(/\s+/).length >= 5) return true;
  }
  return sentence.split(/\s+/).some(tokenIsLeaky);
}

function filterFactsText(text) {
  let dropped = false;
  const keptLines = [];
  for (const line of text.split(/\r\n|\r|\n/)) {
    const parts = line.split(/((?<=[.!?])\s+)/);
    let kept = "";
    for (let index = 0; index < parts.length; index += 2) {
      const sentence = parts[index];
      if (!sentence.trim()) continue;
      if (sentenceIsLeaky(sentence)) {
        dropped = true;
        continue;
      }
      if (kept) kept += parts[index - 1] ?? " ";
      kept += sentence;
    }
    if (kept.trim()) keptLines.push(kept);
  }
  return { text: keptLines.join("\n"), dropped };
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
  const hasUnexpectedKey = Object.keys(parsed).some((key) => !ALLOWED_KEYS.has(key));
  if (hasUnexpectedKey || typeof parsed.facts !== "string") {
    return fallback(restoration.value);
  }

  const filtered = filterFactsText(parsed.facts);
  const incompleteTypeInvalid = hasOwn(parsed, "incomplete") && typeof parsed.incomplete !== "boolean";
  return {
    facts: filtered.text,
    incomplete:
      parsed.incomplete === true || incompleteTypeInvalid || filtered.dropped || restoration.invalid,
    restoration: restoration.value,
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
