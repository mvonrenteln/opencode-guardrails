# Flake Register

Optional template for tracking flaky or non-deterministic tests and commands. Replace placeholders with real entries. Do not include secrets, credentials, or live data; use neutral descriptions and redacted identifiers.

## Rules

- Record a flake as soon as it is observed, including the exact command and environment.
- Keep the entry open until the cause is fixed or a temporary quarantine has an owner and follow-up.
- Do not silently retry until green; capture the failure output first.
- Add regression coverage when fixing a flake.

## Entries

| ID | Date | Test or command | Symptom | Frequency | Environment | Suspected cause | Owner | Status / next action | Link |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F-001 | `<YYYY-MM-DD>` | `<exact command>` | `<brief failure summary>` | `<e.g. 2/10 runs>` | `<OS, runtime, worktree>` | `<hypothesis>` | `<owner>` | `<open / investigating / fixed / quarantined>` | `<issue or note>` |
| F-002 | `<YYYY-MM-DD>` | `<exact command>` | `<brief failure summary>` | `<e.g. once>` | `<OS, runtime, worktree>` | `<unknown>` | `<owner>` | `<open>` | `<issue or note>` |

## Resolution notes

- F-001: `<root cause, fix, regression test link, date resolved>`
