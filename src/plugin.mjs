import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { CONFIG_ERROR_PREFIX, DEFAULT_CONFIG_PATH, loadConfig, loadFallbackConfig } from "./config.mjs";
import { ruleError } from "./errors.mjs";
import { checkBrowser } from "./rules/browser.mjs";
import { checkModels } from "./rules/models.mjs";
import { checkPrivacy } from "./rules/privacy.mjs";
import { SUBAGENT_TOOL, createSessionGuard } from "./rules/sessions.mjs";
import { checkShell } from "./rules/shell.mjs";

const PLUGIN_ID = "opencode-guardrails";
const ROOT_MISSING_RULE = "GUARDRAILS_ROOT_MISSING";
const JSON_POINTER_PATTERN = /^(?:\/(?:[^~]|~[01])*)*$/;
const POINTER_COMPONENT_PATTERN = /^[\w$-]+$/;

export const LOCAL_DIAGNOSIS_TOOL = "local_diagnosis";
export const LOCAL_ACCESS_RULES = Object.freeze({
  agentNotAllowed: "LOCAL_ACCESS_AGENT_NOT_ALLOWED",
  diagnosisNotAllowed: "LOCAL_DIAGNOSIS_NOT_ALLOWED",
});

const SPECIALIST_AGENTS = new Set(["log-analyst", "live-tester"]);
const DIAGNOSIS_KEYS = new Set(["role", "question", "model"]);
const DELEGATION_AGENT_KEYS = new Set(["agent", "subagenttype", "agenttype"]);

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeAgentName(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function isSpecialistAgent(value) {
  return SPECIALIST_AGENTS.has(normalizeAgentName(value));
}

function isSpecialistDelegation(input) {
  if (!isRecord(input)) return false;
  for (const [key, value] of Object.entries(input)) {
    const normalizedKey = key.toLowerCase().replace(/[-_\s]/g, "");
    if (DELEGATION_AGENT_KEYS.has(normalizedKey) && isSpecialistAgent(value)) return true;
  }
  return false;
}

/**
 * Validate one local_diagnosis input against a resolved guardrails config.
 * Exported for reuse by the project bootstrap, which applies the same
 * fail-closed shape check before executing the controlled tool: an opt-in
 * localAccess block is required, the role must be an exact specialist role, the
 * question must be a non-empty string, an optional model must match a
 * configured local model exactly, and extra parameters are rejected. The
 * question is privacy-checked as a subagent prompt so secrets cannot be
 * routed to a local model through this tool. Invalid shapes throw
 * LOCAL_DIAGNOSIS_NOT_ALLOWED; a leaking question throws the privacy rule.
 * Error messages never echo input values.
 */
export function validateDiagnosisInput(input, config, root = ".") {
  const deny = () => {
    throw new Error(LOCAL_ACCESS_RULES.diagnosisNotAllowed);
  };
  const models = config?.localAccess?.models;
  if (!Array.isArray(models)) deny();
  if (!isRecord(input)) deny();
  for (const key of Object.keys(input)) {
    if (!DIAGNOSIS_KEYS.has(key)) deny();
  }
  if (!SPECIALIST_AGENTS.has(input.role)) deny();
  if (typeof input.question !== "string" || input.question.trim().length === 0) deny();
  if ("model" in input) {
    if (typeof input.model !== "string" || !models.includes(input.model)) deny();
  }
  checkPrivacy("subagent", { prompt: input.question }, root, config);
}

/**
 * Hook guard for the controlled local_diagnosis tool. Any ordinary (named,
 * non-specialist) caller may use it; specialist sessions and unnamed
 * callers may not. The actual tool execution (including any private browser
 * adapter) is wired elsewhere; this hook only decides whether a call may
 * proceed.
 */
function checkLocalDiagnosis(event, root, config) {
  const caller = normalizeAgentName(event?.agent);
  if (!caller || SPECIALIST_AGENTS.has(caller)) {
    throw new Error(LOCAL_ACCESS_RULES.diagnosisNotAllowed);
  }
  validateDiagnosisInput(event.input, config, root);
}

function resolveRoot(ctx) {
  const directory = ctx?.location?.directory;
  if (typeof directory !== "string" || directory.trim().length === 0) {
    throw ruleError(ROOT_MISSING_RULE);
  }
  let current = resolve(directory);
  for (;;) {
    if (existsSync(join(current, DEFAULT_CONFIG_PATH))) return current;
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return resolve(directory);
}

function sanitizeConfigPointer(pointer) {
  if (pointer === "") return "";
  const safe = [];
  for (const component of pointer.split("/").slice(1)) {
    if (!POINTER_COMPONENT_PATTERN.test(component)) break;
    safe.push(component);
  }
  return safe.length === 0 ? "" : `/${safe.join("/")}`;
}

function normalizeConfigError(error) {
  const message = error?.message;
  if (typeof message === "string" && message.startsWith(CONFIG_ERROR_PREFIX)) {
    const rawPointer = message.slice(CONFIG_ERROR_PREFIX.length);
    if (rawPointer === "" || JSON_POINTER_PATTERN.test(rawPointer)) {
      // Defense in depth: only known schema components and array indices may
      // reach the warning text. Anything else truncates at the nearest safe
      // parent, so arbitrary configuration keys or control characters can
      // never be echoed into logs.
      const pointer = sanitizeConfigPointer(rawPointer);
      return new Error(
        pointer
          ? `${CONFIG_ERROR_PREFIX}${pointer}: invalid value`
          : `${CONFIG_ERROR_PREFIX} invalid file`,
      );
    }
  }
  return new Error(`${CONFIG_ERROR_PREFIX} invalid file`);
}

async function disposeRegistrations(registrations) {
  let firstError;
  for (const registration of registrations) {
    if (typeof registration?.dispose === "function") {
      try {
        await registration.dispose();
      } catch (error) {
        firstError ??= error;
      }
    }
  }
  if (firstError !== undefined) throw firstError;
}

function createCleanup(registrations, sessions) {
  let disposed = false;
  return async () => {
    if (disposed) return;
    disposed = true;
    sessions?.clear();
    await disposeRegistrations(registrations);
  };
}

/**
 * Snapshot configuration at setup and register both execution hooks. A
 * missing or invalid configuration degrades to the conservative built-in
 * fallback instead of rejecting every call, so repair work (fixing the
 * configuration, repairing Git submodules) stays possible. Cleanup releases
 * registrations and discards in-memory session state.
 */
const plugin = {
  id: PLUGIN_ID,
  async setup(ctx) {
    const root = resolveRoot(ctx);

    let config;
    let configError = null;
    try {
      config = loadConfig(root);
    } catch (error) {
      configError = normalizeConfigError(error);
    }
    const usingFallback = configError !== null;

    if (configError !== null) {
      // A broken configuration must not block the very tools needed to
      // repair it: rejecting every call here once deadlocked submodule
      // repair, because even "git submodule ..." could not run anymore.
      // Degrade to the conservative built-in fallback and surface the
      // configuration error instead.
      config = loadFallbackConfig();
      console.warn(
        `[opencode-guardrails] ${configError.message}; enforcing built-in fallback guardrails until the configuration is fixed`,
      );
    }

    const registrations = [];

    const sessions = config.sessions.enabled
      ? createSessionGuard({ maxContinuations: config.sessions.maxContinuations })
      : null;

    try {
      registrations.push(
        await ctx.tool.hook("execute.before", (event) => {
          if (event.tool === LOCAL_DIAGNOSIS_TOOL) {
            checkLocalDiagnosis(event, root, config);
            return;
          }
          // With localAccess the privileged adapter stays private to
          // local_diagnosis, so native browser tools and specialist delegation
          // are denied outright; the only route to a specialist role is
          // local_diagnosis above. While the built-in fallback is enforced the
          // project's localAccess is unknown: apply the same restrictions
          // conservatively instead of silently dropping them.
          if (usingFallback || config.localAccess) {
            checkBrowser(event);
            const specialistCaller = isSpecialistAgent(event.agent);
            const specialistDelegation =
              event.tool === SUBAGENT_TOOL && isSpecialistDelegation(event.input);
            if (specialistCaller || specialistDelegation) {
              throw new Error(LOCAL_ACCESS_RULES.agentNotAllowed);
            }
          }
          if (config.privacy.enabled) {
            checkPrivacy(event.tool, event.input, root, config);
          }
          if (config.shell.enabled && event.tool === "shell") {
            checkShell(event.input, root, config);
          }
          if (event.tool === SUBAGENT_TOOL) {
            if (config.models.enabled) {
              checkModels(event.input, config);
            }
            if (sessions !== null) {
              sessions.before(event);
            }
          }
        }),
      );
      registrations.push(
        await ctx.tool.hook("execute.after", (event) => {
          if (event.tool === SUBAGENT_TOOL && sessions !== null) {
            sessions.after(event);
          }
        }),
      );
    } catch (error) {
      await disposeRegistrations(registrations);
      throw error;
    }

    return createCleanup(registrations, sessions);
  },
};

export const id = PLUGIN_ID;
export { plugin };
export default plugin;
