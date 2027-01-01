import { isLocalHostname } from "./local-host.mjs";

export const BROWSER_RULES = Object.freeze({
  AGENT_NOT_ALLOWED: "BROWSER_AGENT_NOT_ALLOWED",
  CODE_ORIGIN: "BROWSER_CODE_ORIGIN",
});

const LIVE_AGENT = "live-tester";

const CODE_MODE_TOOLS = new Set([
  "execute",
  "code",
  "code_mode",
  "codemode",
  "execute_code",
  "run_code",
]);

const BROWSER_NAMESPACE = /(?:^|_)(?:chrome_?dev_?tools|live_?chrome|playwright|browser)(?=_|$)/;
const SCHEME_URL_PATTERN = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>\)},;]+/gi;
const BARE_LOCAL_HOST_PATTERN = /(?<![A-Za-z0-9_.-])(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::\d+)?(?![A-Za-z0-9_.-])/i;

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function reject(rule) {
  throw new Error(rule);
}

function normalizeIdentifier(value) {
  if (typeof value !== "string") return "";
  return value
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function containsLocalUrl(code) {
  SCHEME_URL_PATTERN.lastIndex = 0;
  let match;
  while ((match = SCHEME_URL_PATTERN.exec(code)) !== null) {
    let url;
    try {
      url = new URL(match[0]);
    } catch {
      continue;
    }
    if (url.protocol === "file:") return true;
    if (!["http:", "https:", "ws:", "wss:", "ftp:"].includes(url.protocol)) continue;
    if (isLocalHostname(url.hostname)) return true;
  }
  if (/\bfile:(?:\/\/)?/i.test(code)) return true;
  return BARE_LOCAL_HOST_PATTERN.test(code);
}

function checkCodeMode(event, code) {
  if (event.agent === LIVE_AGENT) reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  const compact = code.toLowerCase().replace(/[^a-z0-9]/g, "");
  const normalized = normalizeIdentifier(code);
  if (
    compact.includes("chromedevtools") ||
    compact.includes("livechrome") ||
    compact.includes("playwright") ||
    /(?:^|_)browser(?:_|$)/.test(normalized)
  ) {
    reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  }
  if (containsLocalUrl(code)) reject(BROWSER_RULES.CODE_ORIGIN);
}

/**
 * Native browser MCP tools (Chrome and Playwright namespaces) are always
 * denied: there is no trusted browser namespace at this layer. The private
 * Playwright adapter used by the
 * controlled local diagnosis route is a separate tool and is not governed
 * here. Code Mode calls are denied when they reference a browser namespace
 * or a local URL. Returns false for unhandled calls; failures throw a rule.
 */
export function checkBrowser(event) {
  if (!isRecord(event) || typeof event.tool !== "string") return false;
  if (BROWSER_NAMESPACE.test(normalizeIdentifier(event.tool))) {
    reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  }
  if (!CODE_MODE_TOOLS.has(normalizeIdentifier(event.tool))) return false;
  const code =
    typeof event.input === "string"
      ? event.input
      : isRecord(event.input) && typeof event.input.code === "string"
        ? event.input.code
        : null;
  if (code === null) return false;
  checkCodeMode(event, code);
  return false;
}
