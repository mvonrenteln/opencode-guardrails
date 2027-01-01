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

const BROWSER_NAMESPACE = /(?:^|_)(?:chrome_?dev_?tools|live_?chrome)(?=_|$)/;
const SCHEME_URL_PATTERN = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>)\]},;]+/gi;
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

function isLocalHostname(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (host === "host.docker.internal" || host === "host.containers.internal") return true;
  if (host === "::1" || host === "::" || host === "0.0.0.0") return true;
  if (/^(?:f[cd][0-9a-f]{0,2}|fe[89ab][0-9a-f]):/.test(host) || /^::ffff:/.test(host)) return true;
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

function checkCodeMode(event, code) {
  if (event.agent === LIVE_AGENT) reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  const compact = code.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (compact.includes("chromedevtools") || compact.includes("livechrome")) {
    reject(BROWSER_RULES.AGENT_NOT_ALLOWED);
  }
  if (containsLocalUrl(code)) reject(BROWSER_RULES.CODE_ORIGIN);
}

/**
 * Native Chrome MCP tools are always denied: there is no trusted browser
 * namespace at this layer. The private Playwright adapter used by the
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
  if (!isRecord(event.input) || typeof event.input.code !== "string") return false;
  checkCodeMode(event, event.input.code);
  return false;
}
