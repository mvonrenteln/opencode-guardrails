# Optional process templates

These files are optional documentation and prompt templates. They are **not** loaded automatically by OpenCode or by `opencode-guardrails`, and the plugin does not depend on them at runtime.

They are intentionally generic and use `<placeholder>` values. Before using them, copy what you need into your own process or agent configuration and replace every placeholder with project-specific details. Do not put credentials, live data, or private paths into templates, prompts, or reports.

## Contents

- `coordinator.md` – starter prompt for a coordinator agent that plans, dispatches, reviews, and integrates work.
- `reviewer.md` – starter prompt for an independent reviewer agent.
- `coordinator-workflow.md` – short process covering dispatch, continuation limits, review stages, user acceptance before merge, flake tracking, and retrospective.
- `flake-register.md` – template for recording flaky tests and commands.
- `retro.md` – template for a retrospective after a plan or milestone.

These templates describe a working process only. They do not enforce anything by themselves; configure `opencode-guardrails` separately in `.opencode/guardrails.json`.
