export const BROWSER_RULES = Object.freeze({
  AGENT_NOT_ALLOWED: "BROWSER_AGENT_NOT_ALLOWED",
  TOOL_NOT_ALLOWED: "BROWSER_TOOL_NOT_ALLOWED",
  ORIGIN_NOT_ALLOWED: "BROWSER_ORIGIN_NOT_ALLOWED",
  SCRIPT_ORIGIN: "BROWSER_SCRIPT_ORIGIN",
  CODE_ORIGIN: "BROWSER_CODE_ORIGIN",
  CODE_PROTECTED: "BROWSER_CODE_PROTECTED",
});

const LIVE_AGENT = "live-tester";

const LIVE_BROWSER_TOOLS = new Set([
  "navigate_page",
  "new_page",
  "close_page",
  "list_pages",
  "select_page",
  "take_snapshot",
  "take_screenshot",
  "click",
  "fill",
  "fill_form",
  "hover",
  "press_key",
  "type_text",
  "drag",
  "wait_for",
  "handle_dialog",
  "resize_page",
  "list_console_messages",
  "get_console_message",
  "list_network_requests",
  "get_network_request",
]);

const CODE_MODE_TOOLS = new Set([
  "execute",
  "code",
  "code_mode",
  "codemode",
  "execute_code",
  "run_code",
]);

const SHARED_NAMESPACE = /(?:^|_)(chrome_?dev_?tools)(?=_|$)/;
const LIVE_NAMESPACE = /(?:^|_)(live_?chrome)(?=_|$)/;

const PROTECTED_SEGMENT = /(?:^|[\\/"'`])(?:channels|logs|tiktok-media|tiktok-data|tiktok-favs|tiktok-logs)(?=[\\/"'`]|$)/i;
const PROTECTED_DATABASE = /(?<![A-Za-z0-9_.-])(?:gallery|thumbs)\.db(?:-(?:wal|shm|journal))?(?![A-Za-z0-9_.-])/i;
const PROTECTED_SQLITE = /[A-Za-z0-9_.-]+\.sqlite3?(?![A-Za-z0-9_.-])/i;
const PROTECTED_ENV = /(?:^|[\\/"'`])\.env(?:\.[A-Za-z0-9_-]+)?(?=[\\/"'`]|$)/i;
const PROTECTED_SECRET_FILE = /(?:^|[\\/"'`])[A-Za-z0-9_.-]+\.(?:pem|key)(?=[\\/"'`]|$)/i;
const PROTECTED_CONFIG = /(?:\.config[\\/]opencode\b|\bopencode\.jsonc\b)/i;

const SCHEME_URL_PATTERN = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>)\]},;]+/gi;
const NON_HTTP_SCHEME_PATTERN = /\b(?:file|data|javascript|blob|about):[^\s"'`<>)\]},;]*/gi;
const BARE_LOCAL_HOST_PATTERN = /(?<![A-Za-z0-9_.-])(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::\d+)?(?![A-Za-z0-9_.-])/i;
const RAW_NETWORK_PATTERN = /\bfetch\s*\(|\bnew\s+(?:WebSocket|EventSource|XMLHttpRequest)\b|\bXMLHttpRequest\b|\bnavigator\.sendBeacon\b|\baxios\b|\bhttps?\.request\b|\bnet\.connect\b/i;

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function reject(rule) {
  throw new Error(rule);
}

function normalizeToolName(tool) {
  if (typeof tool !== "string") return "";
  return tool
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function parseBrowserTool(tool) {
  const normalized = normalizeToolName(tool);
  if (normalized.length === 0) return null;
  const shared = SHARED_NAMESPACE.exec(normalized);
  if (shared) {
    const suffix = normalized
      .slice(shared.index + shared[0].length)
      .replace(/^_+/, "");
    return { kind: "shared", tool: suffix };
  }
  const live = LIVE_NAMESPACE.exec(normalized);
  if (live) {
    const suffix = normalized
      .slice(live.index + live[0].length)
      .replace(/^_+/, "");
    return { kind: "live", tool: suffix };
  }
  return null;
}

function normalizeOrigin(value) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (text.length === 0) return null;
  try {
    const url = new URL(text);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (!url.hostname || url.username || url.password) return null;
    return url.origin.toLowerCase();
  } catch {
    return null;
  }
}

function normalizeAllowedOrigins(liveOrigins) {
  const values = liveOrigins instanceof Set
    ? [...liveOrigins]
    : Array.isArray(liveOrigins)
      ? liveOrigins
      : typeof liveOrigins === "string"
        ? [liveOrigins]
        : [];
  const origins = new Set();
  for (const value of values) {
    const origin = normalizeOrigin(value);
    if (origin !== null) origins.add(origin);
  }
  return origins;
}

function parseHttpUrl(value) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (text.length === 0) return null;
  try {
    const url = new URL(text);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (!url.hostname || url.username || url.password) return null;
    return url;
  } catch {
    return null;
  }
}

function isAllowedLiveUrl(url, allowedOrigins) {
  return isLocalHostname(url.hostname) && allowedOrigins.has(url.origin.toLowerCase());
}

function validateNavigationUrl(raw, allowedOrigins) {
  const url = parseHttpUrl(raw);
  if (url === null) reject(BROWSER_RULES.ORIGIN_NOT_ALLOWED);
  if (!isAllowedLiveUrl(url, allowedOrigins)) {
    reject(BROWSER_RULES.ORIGIN_NOT_ALLOWED);
  }
}

function collectStrings(value, result, seen = new Set(), depth = 0) {
  if (typeof value === "string") {
    result.push(value);
    return;
  }
  if (depth > 20 || value === null || typeof value !== "object") return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, result, seen, depth + 1);
    return;
  }
  for (const item of Object.values(value)) collectStrings(item, result, seen, depth + 1);
}

function checkInputStrings(input, allowedOrigins) {
  const strings = [];
  collectStrings(input, strings);
  for (const value of strings) {
    SCHEME_URL_PATTERN.lastIndex = 0;
    let match;
    while ((match = SCHEME_URL_PATTERN.exec(value)) !== null) {
      const url = parseHttpUrl(match[0]);
      if (url === null || !isAllowedLiveUrl(url, allowedOrigins)) {
        reject(BROWSER_RULES.SCRIPT_ORIGIN);
      }
    }
    NON_HTTP_SCHEME_PATTERN.lastIndex = 0;
    if (NON_HTTP_SCHEME_PATTERN.test(value)) {
      reject(BROWSER_RULES.SCRIPT_ORIGIN);
    }
  }
}

function checkLiveBrowser(event, tool, allowedOrigins, trustedLive) {
  if (trustedLive !== true || event.agent !== LIVE_AGENT) {
    reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  }
  if (!LIVE_BROWSER_TOOLS.has(tool)) {
    reject(BROWSER_RULES.TOOL_NOT_ALLOWED);
  }
  const input = isRecord(event.input) ? event.input : {};
  if (tool === "navigate_page") {
    validateNavigationUrl(input.url, allowedOrigins);
  } else if (tool === "new_page" && input.url !== undefined) {
    validateNavigationUrl(input.url, allowedOrigins);
  }
  checkInputStrings(input, allowedOrigins);
}

function isLocalHostname(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (host === "host.docker.internal" || host === "host.containers.internal") return true;
  if (host === "::1" || host === "::" || host === "0.0.0.0") return true;
  if (/^(?:f[cd][0-9a-f]{0,2}|fe[89ab][0-9a-f]):/.test(host)) return true;
  if (/^::ffff:/.test(host)) return true;
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
  const octets = host.split(".").map(Number);
  if (octets.some((octet) => octet < 0 || octet > 255)) return false;
  if (octets[0] === 127 || octets[0] === 0 || octets[0] === 10) return true;
  if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
  if (octets[0] === 192 && octets[1] === 168) return true;
  if (octets[0] === 169 && octets[1] === 254) return true;
  return octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127;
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

function containsProtectedAccess(code) {
  return (
    PROTECTED_SEGMENT.test(code)
    || PROTECTED_DATABASE.test(code)
    || PROTECTED_SQLITE.test(code)
    || PROTECTED_ENV.test(code)
    || PROTECTED_SECRET_FILE.test(code)
    || PROTECTED_CONFIG.test(code)
  );
}

function checkCodeMode(event, code, trustedLive) {
  const compact = code.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (compact.includes("chromedevtools")) {
    reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  }
  const referencesLiveBrowser = compact.includes("livechrome");
  const trustedLiveAgent = trustedLive === true && event.agent === LIVE_AGENT;
  if (referencesLiveBrowser && !trustedLiveAgent) {
    reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  }
  if (containsProtectedAccess(code)) {
    reject(BROWSER_RULES.CODE_PROTECTED);
  }
  if (containsLocalUrl(code)) {
    const allowedNestedBrowserCall = trustedLiveAgent
      && referencesLiveBrowser
      && !RAW_NETWORK_PATTERN.test(code);
    if (!allowedNestedBrowserCall) reject(BROWSER_RULES.CODE_ORIGIN);
  }
}

/**
 * Checks browser MCP and Code Mode calls against the live-testing boundary.
 * Returns true only for an allowed dedicated live-chrome call by the trusted
 * live-tester; returns false for unhandled calls. Failures throw a rule code.
 */
export function checkBrowser(event, liveOrigins, trustedLive = false) {
  if (!isRecord(event) || typeof event.tool !== "string") return false;
  const parsed = parseBrowserTool(event.tool);
  if (parsed !== null) {
    if (parsed.kind === "shared") reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
    const allowedOrigins = normalizeAllowedOrigins(liveOrigins);
    checkLiveBrowser(event, parsed.tool, allowedOrigins, trustedLive);
    return true;
  }
  const normalized = normalizeToolName(event.tool);
  if (!CODE_MODE_TOOLS.has(normalized)) return false;
  if (!isRecord(event.input) || typeof event.input.code !== "string") return false;
  checkCodeMode(event, event.input.code, trustedLive);
  return false;
}
