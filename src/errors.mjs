/**
 * One short cause sentence per rule ID, appended after the ID. Static text
 * only: never interpolate tool-input or configuration values.
 */
export const RULE_DESCRIPTIONS = Object.freeze({
  GUARDRAILS_ROOT_MISSING: "no project directory was provided",
  GUARDRAILS_CONFIG_INVALID: "invalid value",
  INVALID_GLOB: "malformed glob pattern",

  PRIVACY_MODEL_BINDING: "model is missing or not allowed",
  PRIVACY_SENSITIVE_PATH: "path is in a blocked location",
  PRIVACY_PROTECTED_FILE: "file is protected",
  PRIVACY_BROAD_SEARCH: "search starts at the project root",
  PRIVACY_PROMPT_LEAK: "prompt contains a protected path, credential, ID, or log line",
  PRIVACY_LOCAL_HTTP: "target is a local or private HTTP address",

  AGENT_GUARD_SUBAGENT_INVALID_INPUT: "subagent input is malformed",
  AGENT_GUARD_SUBAGENT_BINDING_MISSING: "continuation metadata is missing",
  AGENT_GUARD_SUBAGENT_UNKNOWN_SESSION: "sessionID is not a known child session",
  AGENT_GUARD_SUBAGENT_PARENT_MISMATCH: "continuation is from a different parent session",
  AGENT_GUARD_SUBAGENT_ROLE_MISMATCH: "parent or child role does not match the original spawn",
  AGENT_GUARD_SUBAGENT_CONTINUATION_LIMIT: "continuation limit for this child session is exhausted",

  SHELL_INPUT_INVALID: "shell input is malformed",
  SHELL_WORKDIR_INVALID: "working directory is invalid",
  SHELL_WORKDIR_OUTSIDE_ROOT: "working directory is outside the project root",
  SHELL_SYNTAX_INVALID: "command syntax is invalid",
  SHELL_COMMAND_SUBSTITUTION_FORBIDDEN: "command substitution is not allowed",
  SHELL_COMPOUND_SYNTAX_FORBIDDEN: "compound shell syntax is not allowed",
  SHELL_EVAL_FORBIDDEN: "\"eval\" is not allowed",
  SHELL_GIT_STASH_FORBIDDEN: "\"git stash\" is not allowed",
  SHELL_RUNNER_REQUIRED: "command must run through the runner",
  SHELL_RUNNER_ARGUMENTS_INVALID: "runner call is missing \"--\" or the following command",
  SHELL_PACKAGE_MANAGER_FORBIDDEN: "package manager is not allowed",
  SHELL_PACKAGE_MANAGER_WORKDIR_INVALID: "package manager runs in the wrong directory",
});

/** `<rule>: <one short cause sentence>`; a call-site detail replaces the generic cause. */
export function ruleError(rule, detail) {
  const text = detail ?? RULE_DESCRIPTIONS[rule];
  return new Error(text ? `${rule}: ${text}` : rule);
}

export function failRule(rule, detail) {
  throw ruleError(rule, detail);
}
