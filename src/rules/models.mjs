import { ruleError } from "../errors.mjs";

export const MODEL_RULES = Object.freeze({
  binding: "PRIVACY_MODEL_BINDING",
});

const AGENT_KEYS = new Set([
  "agent",
  "subagenttype",
  "agenttype",
  "name",
  "role",
  "agentname",
  "subagent",
]);

const MODEL_KEYS = new Set(["model", "modelid"]);

function normalizeKey(key) {
  return String(key).toLowerCase().replace(/[-_\s]/g, "");
}

function fail(detail) {
  throw ruleError(MODEL_RULES.binding, detail);
}

/**
 * Enforces provider-agnostic model bindings from config. Base URLs are config data
 * only and are never contacted here. Error messages never echo input values.
 */
export function checkModels(input, config) {
  const models = config?.models;
  if (!models?.enabled || !Array.isArray(models.bindings) || models.bindings.length === 0) {
    return;
  }
  if (typeof input !== "object" || input === null) return;

  let agentText = "";
  const modelValues = [];
  for (const [key, value] of Object.entries(input)) {
    if (typeof value !== "string") continue;
    const normalizedKey = normalizeKey(key);
    if (AGENT_KEYS.has(normalizedKey)) agentText += ` ${value}`;
    if (MODEL_KEYS.has(normalizedKey)) modelValues.push(value);
  }

  const lowerAgentText = agentText.toLowerCase();
  const lowerModelValues = modelValues.map((value) => value.toLowerCase());
  for (const binding of models.bindings) {
    const needle = binding.match.toLowerCase();
    const matched =
      lowerAgentText.includes(needle) ||
      lowerModelValues.some((value) => value.includes(needle));
    if (!matched) continue;
    if (modelValues.length === 0) {
      fail(
        "no model was supplied",
      );
    }
    if (
      !Array.isArray(binding.allowedModels) ||
      !modelValues.every((value) => binding.allowedModels.includes(value))
    ) {
      fail(
        "supplied model is not allowed",
      );
    }
  }
}
