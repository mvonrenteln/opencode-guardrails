import assert from "node:assert/strict";
import test from "node:test";
import { RULE_DESCRIPTIONS, ruleError } from "../src/errors.mjs";
import { MODEL_RULES } from "../src/rules/models.mjs";
import { PRIVACY_RULES } from "../src/rules/privacy.mjs";
import { SESSION_RULES } from "../src/rules/sessions.mjs";

const SHELL_RULES = [
  "SHELL_INPUT_INVALID",
  "SHELL_WORKDIR_INVALID",
  "SHELL_WORKDIR_OUTSIDE_ROOT",
  "SHELL_SYNTAX_INVALID",
  "SHELL_COMMAND_SUBSTITUTION_FORBIDDEN",
  "SHELL_COMPOUND_SYNTAX_FORBIDDEN",
  "SHELL_EVAL_FORBIDDEN",
  "SHELL_GIT_STASH_FORBIDDEN",
  "SHELL_RUNNER_REQUIRED",
  "SHELL_RUNNER_ARGUMENTS_INVALID",
  "SHELL_PACKAGE_MANAGER_FORBIDDEN",
  "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID",
];

test("every known rule ID resolves to a plain-language explanation", () => {
  const known = [
    "GUARDRAILS_ROOT_MISSING",
    "GUARDRAILS_CONFIG_INVALID",
    ...Object.values(PRIVACY_RULES),
    ...Object.values(SESSION_RULES),
    ...Object.values(MODEL_RULES),
    ...SHELL_RULES,
  ];
  for (const rule of known) {
    const description = RULE_DESCRIPTIONS[rule];
    assert.equal(typeof description, "string", `${rule} has no description`);
    assert.ok(description.length > 0 && description.length <= 80, `${rule} description is not one short sentence`);
    assert.ok(!/configuration|guardrails\.json|requireAbsoluteWorkdir/.test(description), `${rule} points at the configuration`);
    assert.ok(
      ruleError(rule).message.startsWith(`${rule}: ${description}`),
      `${rule} message does not start with the rule ID prefix`,
    );
  }
});

test("ruleError keeps the rule ID as prefix and prefers a call-site detail", () => {
  assert.match(ruleError("SHELL_INPUT_INVALID", "the \"command\" parameter is missing").message,
    /^SHELL_INPUT_INVALID: the "command" parameter is missing/);
  assert.equal(ruleError("SOME_UNKNOWN_RULE").message, "SOME_UNKNOWN_RULE");
});
