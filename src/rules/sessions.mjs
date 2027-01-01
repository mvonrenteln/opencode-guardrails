import { ruleError } from "../errors.mjs";

export const SUBAGENT_TOOL = "subagent";

export const SESSION_RULES = Object.freeze({
  INVALID_INPUT: "AGENT_GUARD_SUBAGENT_INVALID_INPUT",
  BINDING_MISSING: "AGENT_GUARD_SUBAGENT_BINDING_MISSING",
  UNKNOWN_SESSION: "AGENT_GUARD_SUBAGENT_UNKNOWN_SESSION",
  PARENT_MISMATCH: "AGENT_GUARD_SUBAGENT_PARENT_MISMATCH",
  ROLE_MISMATCH: "AGENT_GUARD_SUBAGENT_ROLE_MISMATCH",
  CONTINUATION_LIMIT: "AGENT_GUARD_SUBAGENT_CONTINUATION_LIMIT",
});

const MAX_CHILDREN = 10_000;

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

function reject(rule, detail) {
  throw ruleError(rule, detail);
}

function resolveContinuationLimit(options) {
  if (options === undefined) return 1;
  if (!isRecord(options)) reject(SESSION_RULES.INVALID_INPUT);
  if (!Object.hasOwn(options, "maxContinuations")) return 1;
  const limit = options.maxContinuations;
  if (!Number.isInteger(limit) || limit < 0) reject(SESSION_RULES.INVALID_INPUT);
  return limit;
}

function isInvalidSessionID(value) {
  return (
    value !== undefined &&
    value !== null &&
    value !== "" &&
    typeof value !== "string"
  );
}

function extractSubagentSessionID(result) {
  if (!isRecord(result)) return undefined;
  const metadata = isRecord(result.metadata) ? result.metadata : undefined;
  const output = isRecord(result.output) ? result.output : undefined;
  const fromMetadata = isNonEmptyString(metadata?.sessionID)
    ? metadata.sessionID
    : undefined;
  const fromOutput = isNonEmptyString(output?.sessionID)
    ? output.sessionID
    : undefined;
  if (fromMetadata !== undefined && fromOutput !== undefined && fromMetadata !== fromOutput) {
    return undefined;
  }
  return fromMetadata ?? fromOutput;
}

/**
 * Tracks exact spawned subagent bindings in memory only. No prompts, descriptions,
 * models, results, or errors are retained. Continuation slots are booked atomically
 * in before so concurrent or failed attempts still consume capacity.
 */
export function createSessionGuard(options) {
  const maxContinuations = resolveContinuationLimit(options);
  const children = new Map();

  function bindChild(sessionID, binding) {
    if (children.has(sessionID)) return;
    if (children.size >= MAX_CHILDREN) {
      const oldest = children.keys().next().value;
      if (oldest !== undefined) children.delete(oldest);
    }
    children.set(sessionID, binding);
  }

  function before(event) {
    if (!isRecord(event) || event.tool !== SUBAGENT_TOOL) return;
    const input = event.input;
    if (!isRecord(input)) {
      reject(
        SESSION_RULES.INVALID_INPUT,
        "subagent input is not an object",
      );
    }

    const requestedSessionID = input.sessionID;
    if (isInvalidSessionID(requestedSessionID)) {
      reject(
        SESSION_RULES.INVALID_INPUT,
        "sessionID is not a string",
      );
    }

    const isContinuation =
      typeof requestedSessionID === "string" && requestedSessionID.length > 0;
    if (!isContinuation) return;

    if (
      !isNonEmptyString(event.sessionID) ||
      !isNonEmptyString(event.agent) ||
      !isNonEmptyString(event.id) ||
      !isNonEmptyString(input.agent)
    ) {
      reject(SESSION_RULES.BINDING_MISSING);
    }

    const child = children.get(requestedSessionID);
    if (child === undefined) reject(SESSION_RULES.UNKNOWN_SESSION);
    if (child.parentSessionID !== event.sessionID) {
      reject(SESSION_RULES.PARENT_MISMATCH);
    }
    if (child.parentRole !== event.agent || child.childRole !== input.agent) {
      reject(SESSION_RULES.ROLE_MISMATCH);
    }
    if (child.continuationsUsed >= maxContinuations) {
      reject(SESSION_RULES.CONTINUATION_LIMIT);
    }
    child.continuationsUsed += 1;
  }

  function after(event) {
    if (!isRecord(event) || event.tool !== SUBAGENT_TOOL) return;
    const input = event.input;
    if (!isRecord(input)) return;

    const requestedSessionID = input.sessionID;
    if (isInvalidSessionID(requestedSessionID)) return;
    if (typeof requestedSessionID === "string" && requestedSessionID.length > 0) {
      return;
    }
    if (event.status !== "completed") return;
    if (
      !isNonEmptyString(event.id) ||
      !isNonEmptyString(event.sessionID) ||
      !isNonEmptyString(event.agent) ||
      !isNonEmptyString(input.agent)
    ) {
      return;
    }

    const actualSessionID = extractSubagentSessionID(event.result);
    if (!isNonEmptyString(actualSessionID)) return;
    if (children.has(actualSessionID)) return;
    bindChild(actualSessionID, {
      parentSessionID: event.sessionID,
      parentRole: event.agent,
      childRole: input.agent,
      continuationsUsed: 0,
    });
  }

  function clear() {
    children.clear();
  }

  return Object.freeze({ before, after, clear });
}
