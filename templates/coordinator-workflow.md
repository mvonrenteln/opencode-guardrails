# Coordinator Workflow

A short, tool-agnostic process for coordinating implementation work with subagents. Replace placeholders such as `<worktree-dir>`, `<test-command>`, `<reviewer>`, `<flake-register>`, and `<retro-template>` with your project's values.

## 1. Plan and brief

- Clarify the goal, acceptance criteria, forbidden paths or data, and verification commands (`<test-command>`).
- Split the work into small, independent tasks. Create isolated worktrees under `<worktree-dir>` when needed.
- Every dispatch brief includes: worktree path, branch, allowed files, constraints, acceptance criteria, test/check commands, and the required report format.

## 2. Dispatch fresh or one small follow-up

- **Fresh subagent:** use a new child session for every independent task or whenever the context would be large or unrelated.
- **One small follow-up:** continue the same child session at most once for a clarification or a narrowly scoped correction. Do not reuse a child session for unrelated work. If a continuation is rejected (unknown session, parent/role mismatch, or continuation limit), start a fresh child with a complete brief instead of trying to bypass the guard.
- **Quota ownership:** only the coordinator manages and consumes the subagent continuation quota and budget. Subagents do not spawn or continue subagents unless explicitly delegated. Failed and parallel continuation attempts can consume capacity, so track them before dispatching.

## 3. Review stages

- **First review:** after implementation, an independent reviewer (`<reviewer>`) checks the diff against requirements, tests, privacy, performance, and scope.
- **Re-review:** after fixes, review the changed parts and the regression tests that cover them.
- **Overall review:** before merge, review the complete diff, test results, documentation, and configuration/schema consistency in one pass. Prefer a fresh reviewer context for the overall review.
- Resolve findings or record why a finding is not applicable with evidence.

## 4. User acceptance before merge

- Run the required checks (`<test-command>`, lint/type-check/build as applicable) and keep the evidence.
- Present a concise summary: what changed, how it was verified, known risks, and open questions.
- Wait for explicit user acceptance before merging or pushing according to the project's merge policy. Do not treat silence as approval.

## 5. Flake register

- Record every observed flaky or non-deterministic test/command in `<flake-register>` with date, exact command, symptom, frequency, environment, suspected cause, owner, and status.
- Rerun once to confirm the symptom and capture logs; do not hide flakes by retrying until green.
- Fix flakes with regression coverage. If a temporary quarantine is unavoidable, assign an owner and a follow-up action.

## 6. Retrospective after the plan

- When the plan or milestone is complete, hold a short retrospective using `<retro-template>`.
- Capture what worked, what did not, root causes, and concrete follow-up actions with owners.
- Update tests, documentation, and these templates when the process reveals a gap. Keep the retrospective free of secrets and live data.
