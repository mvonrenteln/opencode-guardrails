import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { CONFIG_ERROR_PREFIX, DEFAULT_CONFIG_PATH, loadConfig } from "./config.mjs";
import { ruleError } from "./errors.mjs";
import { checkModels } from "./rules/models.mjs";
import { checkPrivacy } from "./rules/privacy.mjs";
import { SUBAGENT_TOOL, createSessionGuard } from "./rules/sessions.mjs";
import { checkShell } from "./rules/shell.mjs";

const PLUGIN_ID = "opencode-guardrails";
const ROOT_MISSING_RULE = "GUARDRAILS_ROOT_MISSING";
const JSON_POINTER_PATTERN = /^(?:\/(?:[^~]|~[01])*)*$/;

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

function normalizeConfigError(error) {
  const message = error?.message;
  if (typeof message === "string" && message.startsWith(CONFIG_ERROR_PREFIX)) {
    const pointer = message.slice(CONFIG_ERROR_PREFIX.length);
    if (pointer === "" || JSON_POINTER_PATTERN.test(pointer)) {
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
 * Snapshot configuration at setup and register both execution hooks. Invalid
 * configuration rejects every before call; this guarantee requires a loaded
 * plugin. Cleanup releases registrations and discards in-memory session state.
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

    const registrations = [];

    if (configError !== null) {
      try {
        registrations.push(
          await ctx.tool.hook("execute.before", () => {
            throw new Error(configError.message);
          }),
        );
        registrations.push(
          await ctx.tool.hook("execute.after", () => {}),
        );
      } catch (error) {
        await disposeRegistrations(registrations);
        throw error;
      }
      return createCleanup(registrations, null);
    }

    const sessions = config.sessions.enabled
      ? createSessionGuard({ maxContinuations: config.sessions.maxContinuations })
      : null;

    try {
      registrations.push(
        await ctx.tool.hook("execute.before", (event) => {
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
