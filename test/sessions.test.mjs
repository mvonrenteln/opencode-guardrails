import assert from "node:assert/strict";
import test from "node:test";
import {
  SESSION_RULES,
  SUBAGENT_TOOL,
  createSessionGuard,
} from "../src/rules/sessions.mjs";

const PARENT_SESSION = "ses_parent_1";
const PARENT_ROLE = "coordinator";
const CHILD_ROLE = "developer";
const CHILD_SESSION = "ses_child_1";

function spawnBefore({
  id = "call_spawn_1",
  sessionID = PARENT_SESSION,
  agent = PARENT_ROLE,
  inputAgent = CHILD_ROLE,
  childSessionID = undefined,
  prompt = "prompt with sensitive marker SECRET_PROMPT",
  description = "sensitive description",
} = {}) {
  return {
    tool: SUBAGENT_TOOL,
    codemode: false,
    sessionID,
    agent,
    messageID: "msg_1",
    id,
    input: {
      agent: inputAgent,
      description,
      prompt,
      ...(childSessionID === undefined ? {} : { sessionID: childSessionID }),
    },
  };
}

function completedAfter(before, actualSessionID = CHILD_SESSION) {
  return {
    ...before,
    status: "completed",
    result: {
      output: { sessionID: actualSessionID, status: "running", output: "running" },
      content: `The subagent is working in the background (sessionID: ${actualSessionID}).`,
      metadata: { sessionID: actualSessionID, status: "running" },
    },
  };
}

function errorAfter(before) {
  return {
    ...before,
    status: "error",
    error: { message: "tool failed" },
  };
}

function bindChild(
  guard,
  {
    callId = "call_spawn_1",
    childSessionID = CHILD_SESSION,
    parentSessionID = PARENT_SESSION,
    parentRole = PARENT_ROLE,
    childRole = CHILD_ROLE,
    input = {},
  } = {},
) {
  const before = spawnBefore({
    id: callId,
    sessionID: parentSessionID,
    agent: parentRole,
    inputAgent: childRole,
    ...input,
  });
  guard.before(before);
  guard.after(completedAfter(before, childSessionID));
  return before;
}

function continuationEvent({
  id = "call_continue_1",
  sessionID = PARENT_SESSION,
  agent = PARENT_ROLE,
  childSessionID = CHILD_SESSION,
  inputAgent = CHILD_ROLE,
  prompt = "continue SECRET_PROMPT",
} = {}) {
  return spawnBefore({
    id,
    sessionID,
    agent,
    inputAgent,
    childSessionID,
    prompt,
  });
}

function assertRule(error, rule) {
  assert.ok(error instanceof Error);
  assert.ok(
    error.message === rule || error.message.startsWith(`${rule}: `),
    `expected rule prefix ${rule}, got: ${error.message}`,
  );
}

test("spawn without session ID is allowed and completed result binds exact child ID", () => {
  const guard = createSessionGuard();
  const before = spawnBefore();
  assert.doesNotThrow(() => guard.before(before));
  assert.doesNotThrow(() => guard.after(completedAfter(before)));

  const continuation = continuationEvent();
  assert.doesNotThrow(() => guard.before(continuation));
});

test("empty string session ID behaves like a restart without ID", () => {
  const guard = createSessionGuard();
  const before = spawnBefore({ childSessionID: "" });
  assert.doesNotThrow(() => guard.before(before));
  assert.doesNotThrow(() => guard.after(completedAfter(before)));
  assert.doesNotThrow(() => guard.before(continuationEvent()));
});

test("continuation accepts only the exact recorded child session ID", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  for (const guessed of [
    "ses_child",
    "child_1",
    "ses_child_10",
    `${CHILD_SESSION}_extra`,
    "ses_guessed",
  ]) {
    assert.throws(
      () => guard.before(continuationEvent({ childSessionID: guessed })),
      (error) => {
        assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
        assert.ok(!error.message.includes(guessed));
        return true;
      },
    );
  }
});

test("continuation rejects a parent session mismatch", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  assert.throws(
    () =>
      guard.before(
        continuationEvent({ sessionID: "ses_parent_other" }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.PARENT_MISMATCH);
      assert.ok(!error.message.includes("ses_parent_other"));
      return true;
    },
  );
});

test("continuation rejects child role and parent role mismatches", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  assert.throws(
    () => guard.before(continuationEvent({ inputAgent: "reviewer" })),
    (error) => {
      assertRule(error, SESSION_RULES.ROLE_MISMATCH);
      return true;
    },
  );
  assert.throws(
    () => guard.before(continuationEvent({ agent: "developer" })),
    (error) => {
      assertRule(error, SESSION_RULES.ROLE_MISMATCH);
      return true;
    },
  );
  assert.doesNotThrow(() => guard.before(continuationEvent()));
});

test("only one continuation is allowed per child; a new spawn without ID remains allowed", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const first = continuationEvent();
  assert.doesNotThrow(() => guard.before(first));
  assert.doesNotThrow(() => guard.after(completedAfter(first)));

  const second = continuationEvent({ id: "call_continue_2", prompt: "second" });
  assert.throws(
    () => guard.before(second),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      assert.ok(!error.message.includes(CHILD_SESSION));
      return true;
    },
  );

  const restart = spawnBefore({ id: "call_spawn_2" });
  assert.doesNotThrow(() => guard.before(restart));
  assert.doesNotThrow(() => guard.after(completedAfter(restart, "ses_child_2")));
  assert.doesNotThrow(() =>
    guard.before(
      continuationEvent({ id: "call_continue_3", childSessionID: "ses_child_2" }),
    ),
  );
});

test("a failed continuation result still consumes the single continuation", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const failed = continuationEvent({ id: "call_continue_failed" });
  assert.doesNotThrow(() => guard.before(failed));
  assert.doesNotThrow(() => guard.after(errorAfter(failed)));

  assert.throws(
    () => guard.before(continuationEvent({ id: "call_continue_retry" })),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("parallel continuation attempts are consumed atomically in before", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const first = continuationEvent({ id: "call_parallel_1" });
  const second = continuationEvent({ id: "call_parallel_2" });
  assert.doesNotThrow(() => guard.before(first));
  assert.throws(
    () => guard.before(second),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
  assert.doesNotThrow(() => guard.after(completedAfter(first, CHILD_SESSION)));
});

test("same call ID from another parent cannot overwrite or clear a running continuation", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const resume = continuationEvent({ id: "call_shared_id" });
  assert.doesNotThrow(() => guard.before(resume));

  const otherParentSpawn = spawnBefore({
    id: "call_shared_id",
    sessionID: "ses_parent_other",
    inputAgent: CHILD_ROLE,
  });
  assert.doesNotThrow(() => guard.before(otherParentSpawn));
  assert.doesNotThrow(() =>
    guard.after(completedAfter(otherParentSpawn, "ses_other_child")),
  );

  assert.throws(
    () => guard.before(continuationEvent({ id: "call_retry" })),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("completed continuation result never registers or overwrites a child binding", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const resume = continuationEvent({ id: "call_resume_alias" });
  assert.doesNotThrow(() => guard.before(resume));
  assert.doesNotThrow(() => guard.after(completedAfter(resume, "ses_resumed_alias")));

  assert.throws(
    () =>
      guard.before(
        continuationEvent({
          id: "call_probe_alias",
          childSessionID: "ses_resumed_alias",
        }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );
  assert.throws(
    () => guard.before(continuationEvent({ id: "call_rebound_parent" })),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("failed or rejected after callbacks cannot delete or reopen a consumed continuation", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const resume = continuationEvent({ id: "call_after_error" });
  assert.doesNotThrow(() => guard.before(resume));
  assert.doesNotThrow(() => guard.after(errorAfter(resume)));
  assert.doesNotThrow(() =>
    guard.after({
      ...errorAfter(resume),
      sessionID: "ses_parent_other",
    }),
  );
  assert.throws(
    () => guard.before(continuationEvent({ id: "call_after_error_retry" })),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("many pending spawns cannot evict a running continuation record", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const resume = continuationEvent({ id: "call_running_resume" });
  assert.doesNotThrow(() => guard.before(resume));
  for (let index = 0; index < 10_050; index += 1) {
    guard.before(spawnBefore({ id: `call_flood_${index}` }));
  }
  assert.throws(
    () => guard.before(continuationEvent({ id: "call_evicted_retry" })),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("repeated identical invalid continuation parameters stay blocked", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const invalid = continuationEvent({
    id: "call_bad_repeat",
    childSessionID: "ses_truncated",
    prompt: "SECRET_REPEAT",
  });
  for (let attempt = 0; attempt < 3; attempt += 1) {
    assert.throws(
      () => guard.before(invalid),
      (error) => {
        assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
        assert.ok(!error.message.includes("SECRET_REPEAT"));
        assert.ok(!error.message.includes("ses_truncated"));
        return true;
      },
    );
  }

  const afterInvalid = completedAfter(invalid, "ses_truncated");
  assert.doesNotThrow(() => guard.after(afterInvalid));
  assert.throws(
    () =>
      guard.before(
        continuationEvent({
          id: "call_bad_after",
          childSessionID: "ses_truncated",
        }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );
});

test("failed spawn results, incomplete callbacks, and missing structured result IDs never bind a guessed ID", () => {
  const guard = createSessionGuard();

  const failedSpawn = spawnBefore({ id: "call_spawn_failed" });
  guard.before(failedSpawn);
  guard.after(errorAfter(failedSpawn));
  assert.throws(
    () => guard.before(continuationEvent({ childSessionID: CHILD_SESSION })),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );

  const missingIdSpawn = spawnBefore({ id: "call_spawn_missing_id" });
  guard.before(missingIdSpawn);
  guard.after({
    ...missingIdSpawn,
    status: "completed",
    result: {
      output: { status: "running" },
      content: `The subagent is working in the background (sessionID: ${CHILD_SESSION}).`,
    },
  });
  assert.throws(
    () => guard.before(continuationEvent({ childSessionID: CHILD_SESSION })),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );

  const incompleteCallback = {
    ...completedAfter(
      spawnBefore({ id: "call_spawn_incomplete" }),
      "ses_incomplete_child",
    ),
    sessionID: "",
  };
  guard.after(incompleteCallback);
  assert.throws(
    () =>
      guard.before(
        continuationEvent({ childSessionID: "ses_incomplete_child" }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );

  const invalidInputCallback = completedAfter(
    spawnBefore({ id: "call_spawn_invalid_input" }),
    "ses_invalid_input_child",
  );
  invalidInputCallback.input = {
    agent: CHILD_ROLE,
    prompt: "x",
    sessionID: 42,
  };
  guard.after(invalidInputCallback);
  assert.throws(
    () =>
      guard.before(
        continuationEvent({ childSessionID: "ses_invalid_input_child" }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );
});

test("mismatched structured result IDs and unbound continuation results fail closed", () => {
  const guard = createSessionGuard();

  const before = spawnBefore({ id: "call_spawn_mismatch" });
  guard.before(before);
  guard.after({
    ...before,
    status: "completed",
    result: {
      output: { sessionID: "ses_output_only" },
      metadata: { sessionID: "ses_metadata_only" },
    },
  });
  for (const candidate of ["ses_output_only", "ses_metadata_only"]) {
    assert.throws(
      () => guard.before(continuationEvent({ childSessionID: candidate })),
      (error) => {
        assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
        return true;
      },
    );
  }

  const unboundAfter = continuationEvent({ id: "call_unbound", childSessionID: "ses_never_bound" });
  guard.after({
    ...unboundAfter,
    status: "completed",
    result: { metadata: { sessionID: "ses_never_bound" } },
  });
  assert.throws(
    () => guard.before(continuationEvent({ childSessionID: "ses_never_bound" })),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );
});

test("output-only structured session ID is accepted when metadata is absent", () => {
  const guard = createSessionGuard();
  const before = spawnBefore({ id: "call_spawn_output_only" });
  guard.before(before);
  guard.after({
    ...before,
    status: "completed",
    result: { output: { sessionID: "ses_output_child" } },
  });
  assert.doesNotThrow(() =>
    guard.before(continuationEvent({ childSessionID: "ses_output_child" })),
  );
});

test("malformed continuation bindings and inputs are rejected safely", () => {
  const guard = createSessionGuard();
  bindChild(guard);

  const malformed = [
    continuationEvent({ sessionID: "" }),
    continuationEvent({ agent: "" }),
    continuationEvent({ inputAgent: "" }),
    continuationEvent({ id: "" }),
    { ...continuationEvent(), input: { agent: CHILD_ROLE, prompt: "x", sessionID: 42 } },
  ];
  for (const event of malformed) {
    assert.throws(
      () => guard.before(event),
      (error) => {
        assert.ok(error instanceof Error);
        assert.ok(error.message.startsWith("AGENT_GUARD_"));
        assert.ok(!error.message.includes("42"));
        return true;
      },
    );
  }
});

test("clear releases in-memory bindings without persisting anything", () => {
  const guard = createSessionGuard();
  bindChild(guard);
  guard.clear();
  assert.throws(
    () => guard.before(continuationEvent()),
    (error) => {
      assertRule(error, SESSION_RULES.UNKNOWN_SESSION);
      return true;
    },
  );
});

test("guard ignores non-subagent tools and does not retain input payloads", () => {
  const guard = createSessionGuard();
  const nonSubagent = {
    ...spawnBefore(),
    tool: "shell",
    input: { command: "echo SECRET_SHELL", workdir: "/tmp" },
  };
  assert.doesNotThrow(() => guard.before(nonSubagent));
  assert.doesNotThrow(() => guard.after(completedAfter(nonSubagent, "ses_shell")));

  const before = spawnBefore({ prompt: "SECRET_PROMPT_NEVER_STORED" });
  guard.before(before);
  const after = completedAfter(before, CHILD_SESSION);
  guard.after(after);
  assert.ok(!JSON.stringify(after.result).includes("SECRET_PROMPT_NEVER_STORED"));
  assert.throws(
    () =>
      guard.before(
        continuationEvent({
          childSessionID: CHILD_SESSION,
          inputAgent: "reviewer",
          prompt: "SECRET_REJECTED",
        }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.ROLE_MISMATCH);
      assert.ok(!error.message.includes("SECRET_REJECTED"));
      assert.ok(!error.message.includes(CHILD_SESSION));
      return true;
    },
  );
});

test("maxContinuations 0 blocks every continuation while new spawns stay allowed", () => {
  const guard = createSessionGuard({ maxContinuations: 0 });
  bindChild(guard);

  assert.throws(
    () => guard.before(continuationEvent()),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      assert.ok(!error.message.includes(CHILD_SESSION));
      return true;
    },
  );

  const restart = spawnBefore({ id: "call_spawn_zero_limit" });
  assert.doesNotThrow(() => guard.before(restart));
  assert.doesNotThrow(() => guard.after(completedAfter(restart, "ses_child_zero")));
  assert.throws(
    () => guard.before(continuationEvent({ childSessionID: "ses_child_zero" })),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("maxContinuations 2 allows exactly two continuations per child", () => {
  const guard = createSessionGuard({ maxContinuations: 2 });
  bindChild(guard);

  const first = continuationEvent({ id: "call_continue_limit_1" });
  const second = continuationEvent({ id: "call_continue_limit_2" });
  const third = continuationEvent({ id: "call_continue_limit_3" });
  assert.doesNotThrow(() => guard.before(first));
  assert.doesNotThrow(() => guard.after(completedAfter(first)));
  assert.doesNotThrow(() => guard.before(second));
  assert.doesNotThrow(() => guard.after(completedAfter(second)));
  assert.throws(
    () => guard.before(third),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );

  const otherSpawn = spawnBefore({ id: "call_spawn_limit_other" });
  assert.doesNotThrow(() => guard.before(otherSpawn));
  assert.doesNotThrow(() => guard.after(completedAfter(otherSpawn, "ses_child_other")));
  assert.doesNotThrow(() =>
    guard.before(
      continuationEvent({ id: "call_continue_other_1", childSessionID: "ses_child_other" }),
    ),
  );
  assert.doesNotThrow(() =>
    guard.before(
      continuationEvent({ id: "call_continue_other_2", childSessionID: "ses_child_other" }),
    ),
  );
  assert.throws(
    () =>
      guard.before(
        continuationEvent({ id: "call_continue_other_3", childSessionID: "ses_child_other" }),
      ),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("maxContinuations 2 consumes failed attempts and books parallel attempts atomically", () => {
  const guard = createSessionGuard({ maxContinuations: 2 });
  bindChild(guard);

  const failed = continuationEvent({ id: "call_continue_failed_2" });
  assert.doesNotThrow(() => guard.before(failed));
  assert.doesNotThrow(() => guard.after(errorAfter(failed)));

  const parallelFirst = continuationEvent({ id: "call_continue_parallel_2a" });
  const parallelSecond = continuationEvent({ id: "call_continue_parallel_2b" });
  assert.doesNotThrow(() => guard.before(parallelFirst));
  assert.throws(
    () => guard.before(parallelSecond),
    (error) => {
      assertRule(error, SESSION_RULES.CONTINUATION_LIMIT);
      return true;
    },
  );
});

test("createSessionGuard rejects invalid maxContinuations without echoing options", () => {
  for (const invalid of [-1, 1.5, "2", null, {}]) {
    assert.throws(
      () => createSessionGuard({ maxContinuations: invalid }),
      (error) => {
        assertRule(error, SESSION_RULES.INVALID_INPUT);
        assert.ok(!error.message.includes("2"));
        return true;
      },
    );
  }
  assert.throws(
    () => createSessionGuard("SECRET_OPTIONS"),
    (error) => {
      assertRule(error, SESSION_RULES.INVALID_INPUT);
      assert.ok(!error.message.includes("SECRET_OPTIONS"));
      return true;
    },
  );
});
