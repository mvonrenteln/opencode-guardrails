# opencode-guardrails

A small guardrail plugin for OpenCode V2. It checks tool calls against a strict per-project JSON configuration and rejects clearly risky or accidental actions before the tool executes. Configuration validation is strict, but a missing or invalid configuration degrades at runtime to conservative built-in guardrails instead of blocking every call, so repair work stays possible.

In plain terms: these guardrails are a **deterministic policy helper against accidental agent mistakes**, not a sandbox, not an operating-system permission boundary, and not a security guarantee. They inspect only tool calls that pass through the registered OpenCode hooks, using known tool names and configured rules. They inspect selected package manifest script definitions but not arbitrary script files; they do not detect every shell construct or bypass technique. Code outside guarded tool calls or changes to configuration can bypass them. Use normal permissions, reviews, backups, and tests as well.

For a complete walkthrough, see [installation](docs/installation.md), [configuration](docs/configuration-guide.md), [troubleshooting](docs/troubleshooting.md), and [architecture](docs/architecture.md).

```text
OpenCode tool call
        |
        v
 execute.before hook
        |
        +-- configuration missing/invalid? --> warn GUARDRAILS_CONFIG_INVALID:<jsonPointer>, use built-in fallback
        |
        +-- privacy enabled?          --> check known tool input      --> PRIVACY_*
        +-- shell enabled + tool=shell --> parse and check command    --> SHELL_*
        +-- tool=subagent?
        |       +-- models enabled?   --> check model binding        --> PRIVACY_MODEL_BINDING
        |       +-- sessions enabled? --> check/consume continuation --> AGENT_GUARD_SUBAGENT_*
        |
        v
 tool executes (unless a rule rejected the call)
        |
        v
 execute.after hook --> completed subagent spawn? record child session binding in memory
```

```mermaid
flowchart TD
  A[OpenCode tool call] --> B{Config valid at setup?}
  B -- no --> X[Warn + load built-in<br/>fallback configuration]
  B -- yes --> C[execute.before]
  X --> C
  C --> D{privacy.enabled?}
  D -- yes --> D1[checkPrivacy for known tool input]
  D -- no --> E{shell.enabled and tool is shell?}
  D1 --> E
  E -- yes --> E1[checkShell]
  E -- no --> F{tool is subagent?}
  E1 --> F
  F -- yes --> G{models.enabled?}
  G -- yes --> G1[checkModels]
  G -- no --> H{sessions.enabled?}
  G1 --> H
  H -- yes --> H1[session guard before: check or consume slot]
  H -- no --> I[Tool executes]
  H1 --> I
  F -- no --> I
  I --> J[execute.after]
  J --> K{tool is subagent and sessions.enabled?}
  K -- yes --> K1[record completed spawn binding in memory]
  K -- no --> L[Done]
  K1 --> L
  D1 -. rule violation .-> R[Thrown error, no tool execution]
  E1 -. rule violation .-> R
  G1 -. rule violation .-> R
  H1 -. rule violation .-> R
```

## Installation

### Git submodule (recommended)

Add the repository as a Git submodule inside the target project under `.opencode/plugins/opencode-guardrails`:

```sh
git submodule add <repository-url> .opencode/plugins/opencode-guardrails
git submodule update --init --recursive
```

OpenCode V2 discovers plugins under `.opencode/plugins` and uses package exports when available. This package exports `src/plugin.mjs`; `index.ts` re-exports the plugin as a compatibility entry point. The plugin has no third-party runtime dependencies and uses Node built-ins.

A local copy under `.opencode/plugins/opencode-guardrails` works for trying the plugin out. Vendoring the source directly into the host project is not recommended: a Git submodule keeps updates explicit and reviewable.

### Configuration file

Create `.opencode/guardrails.json` in the project root. It is strict JSON (no comments, no trailing commas). `"version": 1` is mandatory, including when `"extends"` is present. An optional `"$schema"` string is ignored at runtime and exists for editor assistance only; point it at the schema shipped with the plugin, for example:

```json
{
  "$schema": "./plugins/opencode-guardrails/schema/guardrails.schema.json",
  "version": 1,
  "extends": "npm-basic"
}
```

Validation is strict:

- Unknown keys, wrong types, missing or non-`1` `version`, unknown presets, invalid glob patterns, invalid URLs, and invalid `worktreeDir` values are rejected. Unknown keys are reported at their nearest safe parent in the JSON Pointer: the key name itself is arbitrary user input and is never echoed into warnings or logs.
- The plugin loads the configuration once during `setup` (resolving the project root from `ctx.location.directory`). Restart or reload the plugin after changing the file.
- If the project root is unavailable, setup fails with `GUARDRAILS_ROOT_MISSING`.
- If the configuration is missing, unreadable, malformed, or invalid, setup logs `GUARDRAILS_CONFIG_INVALID:<jsonPointer>` (the pointer is empty for file-level errors) and enforces the [built-in fallback](#built-in-fallback) configuration instead of rejecting every tool call, so repair work such as fixing the configuration or repairing Git submodules stays possible. The pointer is sanitized to known schema components and array indices. Error messages never include configuration or tool-input values.
- Rule violations throw the rule ID followed by one short cause sentence, for example `SHELL_INPUT_INVALID: "workdir" parameter is missing`. The rule ID remains the prefix before the first `: `, so tooling can still match on it. Explanations are static text: they never echo paths, commands, prompts, tokens, or model names from the rejected call.

### Built-in fallback

When the project configuration is missing or invalid, the plugin enforces a conservative built-in configuration instead of rejecting every tool call (a behavior that once deadlocked repair work, because even `git submodule ...` could not run anymore). The fallback keeps generic secret protection (`.env`, `.env.*`, `*.pem`, `*.key`), local-HTTP blocking, prompt-leak checks, broad-search blocking, subagent session guarding (default limits), and shell confinement active, forbids substitution/compound/eval/`git stash` constructs and every package manager, and relaxes `requireAbsoluteWorkdir` so commands stay runnable. While the fallback is enforced the project's `localAccess` is unknown, so the privileged routes stay denied as well: `local_diagnosis`, native browser tools, and specialist delegation are rejected until the configuration is fixed and reloaded. Project-specific protections (blocked path components, file patterns, package-manager and runner rules, model bindings, `localAccess`) come only from your configuration: fix and reload as soon as possible. The fallback is validated at module load and never reads your configuration.

### Presets and merging

`"extends"` selects one built-in preset: `"npm-basic"`. Objects in your configuration merge recursively over the preset; arrays replace the preset arrays (they are not concatenated). Setting `commands.runner` to `null` replaces a preset runner object with `null`. Built-in presets are validated on module load.

Starters live in `examples/`:

| File | Base | Purpose |
| --- | --- | --- |
| `examples/npm-example.json` | `extends: "npm-basic"` | npm-only project with models disabled and extra protected secret files (`.env`, `.env.*`, `*.pem`, `*.key`). |

Copy an example to `.opencode/guardrails.json` and adapt it to the project. The `$schema` path in the examples is relative to the examples directory and only affects editor hints.

## Configuration reference

The defaults below are what the runtime resolves for `{ "version": 1 }` without a preset. Each group is optional. Values marked with preset examples are data supplied by presets, not hardcoded in the core validator.

### `sessions`

| Field | Type / values | Default | Behavior |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Enables the in-memory subagent continuation guard. |
| `maxContinuations` | integer `0`–`5` | `1` | Maximum continuations allowed for one recorded child session. `0` blocks every continuation while fresh spawns remain allowed. |

The session guard records only exact child session IDs returned by completed `subagent` spawns (from `result.metadata.sessionID` or `result.output.sessionID`; mismatched IDs are not guessed). It retains no prompts, descriptions, models, results, or errors. Bindings live in memory only and are cleared on plugin cleanup, reload, or restart; up to 10,000 bindings are kept, evicting the oldest when full. Continuation slots are booked atomically in `execute.before`, so failed or concurrent continuation attempts still consume capacity.

### `shell`

| Field | Type / values | Default | Behavior |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Enables shell checks. When `false`, `checkShell` returns immediately without validating input or paths. |
| `requireAbsoluteWorkdir` | boolean | `true` | Requires an absolute existing directory as `workdir`. When `false`, relative or missing `workdir` resolves against the project root (defaulting to the root). |
| `confineToRoot` | boolean | `true` | Requires the effective workdir, `cd`, and directory options (`git -C`/`--work-tree`, `env -C`, package-manager `--prefix`/`--dir`/`-C`) to stay inside the project root (or a recognized registered linked checkout). Ordinary file arguments and shell redirects are **not** constrained by this option; those are covered by the privacy rules. When `false`, existing outside workdirs are allowed, but command rules still apply. |
| `allowRegisteredWorktrees` | boolean | `true` | Allows a linked Git worktree under `worktreeDir` to act as its own checkout root when its Git metadata is reciprocal and registered (for example `.worktrees/<name>`). |
| `worktreeDir` | non-empty relative path string | `".worktrees"` | Directory containing registered linked worktrees. Must be relative and must not contain empty, `.`, or `..` segments; nested paths such as `"agents/worktrees"` are allowed. OS separators are normalized to `/`. |
| `forbid` | array of `"substitution"`, `"compound"`, `"eval"`, `"git-stash"` | all four | Selects forbidden shell constructs independently. The array replaces the default/preset array, so `["eval"]` forbids only `eval`. |

The shell parser is structured (tokens, pipelines, lists, `cd`, wrappers, nested shells, redirections, Git global options) rather than a full POSIX shell interpreter. `enabled: false` disables all shell checks, including workdir and syntax checks.

### `commands`

| Field | Type / values | Default | Behavior |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Enables package-manager and runner rules. When `false`, shell basics (syntax, workdir, `forbid`) still run, but package-manager and runner checks are skipped. |
| `packageDir` | non-empty string | `"."` | Directory where package managers must run, resolved relative to the effective checkout root. |
| `allowedManagers` | array of non-empty command arrays (arrays of non-empty strings) | `[]` | Allowed manager argv prefixes. The command's leading arguments must match a prefix token-for-token (case-insensitive, `.exe` stripped); the matched manager is `prefix[0]`, or `prefix[1]` when `prefix[0]` is `corepack`. Examples: `[["npm"]]`, `[["yarn"]]`, `[["corepack", "pnpm"]]`. |
| `forbiddenManagers` | array of non-empty strings | `[]` | Manager names rejected by basename comparison (case-insensitive, `.exe` stripped) before allow-list checks. |
| `allowedScripts` | array of non-empty strings | `[]` | Allowed package script names and canonical manager lifecycle command names (for example `test`, `build`, `install`, `ci`). Other script names are rejected with `SHELL_RUNNER_REQUIRED`. |
| `runner` | `null` or object | `null` | Configures an optional required command runner. `null` removes runner requirements but leaves package-manager and allowed-script checks active. |

`runner` object fields:

| Field | Type / values | Default (when object exists) | Behavior |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Enables runner requirements for this object. When `false`, the runner is inactive. |
| `commands` | array of non-empty command arrays | `[]` | Runner argv prefixes, for example `[["task-gate"]]` or `[["node", "machinery/task-gate.mjs", "--"]]`. Path-like tokens resolve against the effective checkout root; a trailing `--` in a prefix is optional. Invocations must use `<runner-prefix> -- <inner command...>`, and the inner command is checked under shell rules in runner context. |
| `packageDirs` | array of non-empty strings | `[]` | Package directories (relative to the checkout root) where runner wrapping applies to package scripts and manager commands. |
| `wrappedScripts` | array of non-empty strings | `[]` | Script names that must run through the runner in matching `packageDirs`. Declared script definitions are also analyzed when already inside runner context. |

`commands.runner.requiredFor` **does not exist** in this version and is rejected as an unknown key at `/commands/runner/requiredFor`. Runner requirements are controlled by `enabled`, `commands`, `packageDirs`, and `wrappedScripts` together with `allowedScripts`.

When the runner is active, direct test/build/install tools (for example `vitest`, `tsc`, `playwright`, `node --test`, `vite build`, `pytest`, `python -m unittest`, `pip install`, `gradle`, `mvn`, and Node package invocations under `node_modules`) must be wrapped in a configured runner. Package-manager lifecycle commands require wrapping when their package directory is listed in `runner.packageDirs`. Package scripts and lifecycle commands not listed in `allowedScripts` fail regardless of runner mode.

### `privacy`

| Field | Type / values | Default | Behavior |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Disables every privacy check when `false`. |
| `blockedPathComponents` | array of non-empty strings | `[]` | Case-insensitive path-component names protected from read, grep, glob, patch, shell, webfetch `file:` targets, and subagent prompt paths (after decoding and slash normalization, and after resolving symlinks). Empty disables component protection. |
| `blockedFilePatterns` | array of glob strings | `[]` | Simple glob patterns (`*`, `**`, `?`, character classes such as `[0-9]` or `[!0-9]`, backslash escapes) matched case-insensitively against path components and shell glob targets, producing `PRIVACY_PROTECTED_FILE`. Also used for protected-file path mentions in subagent prompts. Invalid globs fail configuration validation. |
| `broadSearchFromRoot` | boolean | `true` | Blocks root-wide searches and root listing globs (for example bare `grep`/`rg`, `glob` with `**/*`, recursive root `grep`/`find`/`tree`/`du`/`ls`). When `false`, broad searches are allowed but direct path and file protection remain. |
| `localHttp` | object | `{ "enabled": true, "allowedOrigins": [] }` | Controls local/private-network HTTP target checks. |
| `localHttp.enabled` | boolean | `true` | Blocks webfetch URLs and shell `curl`/`wget` targets whose hostnames or address literals are classified as local or private unless their exact origin is in `allowedOrigins`. No DNS lookup is performed. `file:` URLs still receive path checks. |
| `localHttp.allowedOrigins` | array of HTTP(S) origins | `[]` | Exact allowed origins. Only scheme, host, and port are permitted (optional trailing `/`); credentials, paths other than `/`, queries, and fragments are invalid. Matching is by normalized origin. |
| `secrets` | object | `{ "enabled": true, "protectedFiles": [], "tokenPatterns": true }` | Controls secret-file and credential-pattern checks. |
| `secrets.enabled` | boolean | `true` | When `false`, `protectedFiles` and token-pattern checks are disabled; `blockedFilePatterns` remain active. |
| `secrets.protectedFiles` | array of glob strings | `[]` | Additional protected file patterns, validated like `blockedFilePatterns`, producing `PRIVACY_PROTECTED_FILE` for file access. They do not replace `blockedFilePatterns` and do not feed the prompt path check. |
| `secrets.tokenPatterns` | boolean | `true` | When `secrets.enabled` is also true, checks subagent prompts for credential-like patterns: `password`/`token`/`secret`/`api_key` style assignments, `Bearer` tokens, `sk-`/`pk-`, `gh*_`, AWS access keys, JWTs, private-key headers, and URL userinfo credentials. Numeric-ID and log-line checks in `promptLeak` are independent of this toggle. |
| `promptLeak` | object | `{ "enabled": true }` | Controls subagent prompt privacy checks. |
| `promptLeak.enabled` | boolean | `true` | When `true`, checks subagent prompt fields for paths under blocked components (when followed by a real, non-placeholder segment), blocked file patterns in paths, 16–22 digit numeric IDs, configured token patterns (when enabled), timestamped log lines with levels, bracketed log levels, and HTTP request lines. Rule statements such as “never touch ...” and placeholders like `<item>`, `{id}`, `$VAR`, or `...` are allowed. |

Privacy checks apply to known tool names and aliases, including `read`/`read_file`, `grep`/`rg`/`search`, `glob`/`find`, `patch`/`edit`/`write`/`multiedit`/`create_file`, `shell`/`bash`/`zsh`/`terminal`/`exec`, `webfetch`/`fetch`, and `subagent`/`task`/`dispatch`. Unknown tool names are not inspected by the privacy module. Shell command text is scanned for path tokens, search targets, redirects, nested `sh -c` commands, and `curl`/`wget` targets, including symlink-resolved paths.

### `models`

| Field | Type / values | Default | Behavior |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Enables model binding checks on `subagent` calls. Disabled by default, including in the `npm-basic` preset. |
| `bindings` | array of binding objects | `[]` | Model restrictions checked in order. Empty or disabled means no check. |

Each binding object requires all three fields:

| Field | Type / values | Behavior |
| --- | --- | --- |
| `match` | non-empty string | Case-insensitive substring matched against agent-related string fields (`agent`, `subagent`, `subagenttype`, `agenttype`, `agentname`, `name`, `role`; keys normalized by removing `-`, `_`, spaces) and model-related string fields (`model`, `modelid`). |
| `allowedModels` | non-empty array of non-empty strings | Exact, case-sensitive model identifiers allowed for this binding. When the binding matches, at least one model value must be present and every collected model value must be in the list. If several bindings match, all of them must accept the model. |
| `baseUrl` | non-empty exact HTTP(S) URL with host | Configuration metadata describing the provider endpoint. It must be an exact `http://` or `https://` URL (no surrounding whitespace), is validated by the config loader, and is **never contacted or compared against the tool call** by the model check. |

Model bindings are provider-agnostic. The core implementation and schema contain no vendor names or model identifiers; provider and model names come from your configuration. For example:

```json
{
  "models": {
    "enabled": true,
    "bindings": [
      {
        "match": "example-provider",
        "allowedModels": ["example-provider/example-model"],
        "baseUrl": "https://models.example.invalid/route"
      },
      {
        "match": "other-provider",
        "allowedModels": ["other-provider/example-model"],
        "baseUrl": "https://other.example.invalid/service"
      }
    ]
  }
}
```

Use the exact model identifiers and base URL that the provider configured in OpenCode exposes. To turn model checking off entirely, set `"models": { "enabled": false }` (as in `examples/npm-example.json`).

## Built-in presets

### `npm-basic`

- `sessions`: `enabled: true`, `maxContinuations: 1`.
- `shell`: all defaults (`requireAbsoluteWorkdir: true`, `confineToRoot: true`, `allowRegisteredWorktrees: true`, `worktreeDir: ".worktrees"`, `forbid` all four constructs).
- `commands`: `enabled: true`, `packageDir: "."`, `allowedManagers: [["npm"]]`, `forbiddenManagers: ["npx", "yarn", "pnpm", "bun", "bunx", "corepack"]`, `allowedScripts: ["test", "check", "lint", "lint:fix", "build", "dev", "preview", "typecheck", "install", "ci"]`, `runner: null`.
- `privacy`: `enabled: true`, empty `blockedPathComponents`/`blockedFilePatterns`, `broadSearchFromRoot: true`, `localHttp: { enabled: true, allowedOrigins: [] }`, `secrets: { enabled: true, protectedFiles: [], tokenPatterns: true }`, `promptLeak: { enabled: true }`.
- `models`: `enabled: false`, `bindings: []`.

## Rule reference

Error messages start with the exact rule ID, followed by `: ` and a plain-language explanation (including the concrete cause for input-validation failures, such as a missing `workdir` parameter) before the tool executes. Corrections below describe how to fix the call or configuration without trying to bypass the check.

### Configuration and plugin

| Rule ID | Trigger | Safe correction |
| --- | --- | --- |
| `GUARDRAILS_CONFIG_INVALID:<jsonPointer>` | Reported once at plugin setup (warning log, not thrown per call) when `.opencode/guardrails.json` is missing, unreadable, malformed JSON, or violates the schema: missing/wrong `version`, unknown key, wrong type, invalid preset/glob/URL/`worktreeDir`, etc. The suffix is a JSON Pointer, or empty for file-level errors; it is sanitized to known schema components and array indices, and unknown keys are reported at their nearest safe parent without echoing the key name. The plugin then enforces the [built-in fallback](#built-in-fallback) configuration. | Fix strict JSON and the field named by the pointer. Ensure `"version": 1` is present. Do not rely on the fallback for project-specific protections; fix the configuration and reload the plugin. |
| `GUARDRAILS_ROOT_MISSING` | Plugin `setup` did not receive a usable project directory in `ctx.location.directory`. | Ensure OpenCode starts the plugin with a valid project root context. |

### Sessions (`subagent`)

| Rule ID | Trigger | Safe correction |
| --- | --- | --- |
| `AGENT_GUARD_SUBAGENT_INVALID_INPUT` | Malformed `subagent` input: input is not an object, or `sessionID` is neither omitted, `null`, empty, nor a string. | Pass a normal object input. Omit `sessionID` for a fresh spawn, or pass the exact child session ID string for a continuation. |
| `AGENT_GUARD_SUBAGENT_BINDING_MISSING` | A continuation is missing required binding metadata (`sessionID`, parent `agent`, call `id`, or child `input.agent`). | Call through the normal subagent hook with complete metadata; do not fabricate continuation payloads. |
| `AGENT_GUARD_SUBAGENT_UNKNOWN_SESSION` | Continuation references a child session ID not recorded in the current plugin's memory (unknown, never completed, or cleared by reload/cleanup). | Start a fresh spawn without `sessionID`, or continue only the exact child ID returned by a completed spawn in the same plugin lifetime. |
| `AGENT_GUARD_SUBAGENT_PARENT_MISMATCH` | Continuation comes from a different parent session than the one that spawned the child. | Continue only from the same parent session that owns the child binding. |
| `AGENT_GUARD_SUBAGENT_ROLE_MISMATCH` | Parent role or child role differs from the recorded spawn roles. | Keep the same parent agent role and child agent role for the continuation. |
| `AGENT_GUARD_SUBAGENT_CONTINUATION_LIMIT` | The child session has already used `maxContinuations` slots (default `1`). Failed and concurrent attempts also consume slots because slots are booked in `before`. | Spawn a fresh subagent without `sessionID`, or raise `sessions.maxContinuations` (integer `0`–`5`) if your workflow intentionally needs more continuations. |

### Models (`subagent`)

| Rule ID | Trigger | Safe correction |
| --- | --- | --- |
| `PRIVACY_MODEL_BINDING` | `models.enabled` is true, a binding's `match` matches an agent/model field, and the model is missing, empty, or not an exact case-sensitive member of that binding's `allowedModels`. Every matching binding is checked. | Use one of the exact allowed model identifiers for the matching binding, fix `match`/`allowedModels`/`baseUrl` in configuration, or disable model checking with `"models": { "enabled": false }`. |

### Shell (`shell` tool when `shell.enabled` is true)

| Rule ID | Trigger | Safe correction |
| --- | --- | --- |
| `SHELL_INPUT_INVALID` | Malformed shell input or project root: non-object input, non-string `command`, invalid/missing/non-directory root, missing or wrong-typed `workdir` (required absolute string by default). | Call with a string `command` and a valid existing directory project root; pass an absolute existing directory as `workdir`, or omit it when `requireAbsoluteWorkdir` is false. |
| `SHELL_WORKDIR_INVALID` | `workdir` is relative (when absolute is required), missing, a file, or not a directory; `cd` has no single directory target, uses `-`/options, or targets a missing/file path; a path option such as `git -C` lacks a valid directory. | Use an existing directory inside the project (or registered worktree) and avoid `cd -` or malformed `cd`/directory options. |
| `SHELL_WORKDIR_OUTSIDE_ROOT` | `workdir`, `cd`, `env -C`, `git -C`, `--work-tree`, a package-manager directory option (`--prefix`, `--dir`, `-C`), or a symlink-resolved path escapes the project root or registered checkout. | Keep the workdir and these directory options inside the project root or a properly registered linked worktree under `worktreeDir`. Ordinary file arguments and shell redirects are not limited by `confineToRoot`. Only set `confineToRoot: false` if allowing outside directories is intentional. |
| `SHELL_SYNTAX_INVALID` | Unterminated quotes/substitutions, malformed or trailing operators/redirections, missing option values, or other unparseable shell syntax. | Use valid, simple shell syntax. Split complex commands into separate tool calls instead of relying on malformed concatenation. |
| `SHELL_COMMAND_SUBSTITUTION_FORBIDDEN` | Command substitution `$(...)` or backticks, or process substitution `<(...)`/`>(...)`, while `shell.forbid` includes `"substitution"`. | Run the inner command directly instead of substituting its output. If intentional, remove `"substitution"` from `shell.forbid`. |
| `SHELL_COMPOUND_SYNTAX_FORBIDDEN` | Parenthesized lists, shell control-flow keywords (`if`, `for`, `while`, `{ ... }`, etc.), here-documents, split-string wrappers, or deeply nested constructs while `shell.forbid` includes `"compound"`. | Use simple non-compound commands or a script run through approved tooling. If intentional, remove `"compound"` from `shell.forbid`. |
| `SHELL_EVAL_FORBIDDEN` | `eval` is invoked while `shell.forbid` includes `"eval"`. | Invoke the intended command directly without `eval`, or remove `"eval"` from `shell.forbid`. |
| `SHELL_GIT_STASH_FORBIDDEN` | `git stash` is invoked (including after global Git options, inside wrappers, runner arguments, nested shells, or allowed substitutions) while `shell.forbid` includes `"git-stash"`. | Avoid `git stash`; use explicit Git commands or the project's approved workflow. If intentional, remove `"git-stash"` from `shell.forbid`. |
| `SHELL_RUNNER_REQUIRED` | With the runner active, a direct test/build/install command (including `vitest`, `tsc`, `playwright`, `node --test`, `node_modules` tooling, `vite build`, Python tests/builds/installs, Gradle/Maven) is called without the configured runner; or a package-manager lifecycle command or wrapped script is called without the runner in a matching `packageDirs` directory. A package script not in `allowedScripts` is also rejected, even without an active runner. | Wrap the command in a configured runner prefix with `--`, for example `task-gate -- <command>` or `node machinery/task-gate.mjs -- <command>`. Use allowed scripts and matching `packageDir`/`packageDirs`. Or intentionally adjust `runner`/`allowedScripts`/`wrappedScripts`/`packageDirs` configuration, or set `runner` to `null`/disabled. |
| `SHELL_RUNNER_ARGUMENTS_INVALID` | A configured runner prefix is used without the required `--` separator or with no command after `--`. | Invoke the runner as `<runner-prefix> -- <non-empty inner command>`. |
| `SHELL_PACKAGE_MANAGER_FORBIDDEN` | A manager is listed in `forbiddenManagers`, or the command does not match any prefix in `allowedManagers` (including Corepack invocations without an allowed `["corepack", "<manager>"]` prefix). | Use an allowed manager/prefix (for example `npm`, `yarn`, or `corepack pnpm`), or update `allowedManagers`/`forbiddenManagers` if that manager is intended. |
| `SHELL_PACKAGE_MANAGER_WORKDIR_INVALID` | A package manager is invoked from a directory other than `commands.packageDir`, including via `--prefix`, `--dir`, or `-C` pointing elsewhere. | Run the manager with `workdir` set to the configured package directory (or point the directory option there), or change `commands.packageDir` if the project layout differs. |

### Privacy

| Rule ID | Trigger | Safe correction |
| --- | --- | --- |
| `PRIVACY_SENSITIVE_PATH` | A path component in `blockedPathComponents` appears in a read/grep/glob/patch/shell/webfetch `file:`/subagent path or shell token, including through symlinks or traversal after symlink resolution. | Do not access or mention those locations. Use paths outside blocked components or neutral placeholders. Only change `blockedPathComponents` if that location is genuinely safe to expose. |
| `PRIVACY_PROTECTED_FILE` | A filename/path matches `blockedFilePatterns` or `secrets.protectedFiles` (including symlink aliases and shell wildcards; patch targets and grep includes). Globs that can overlap a protected pattern report the cause `glob may match a protected file`. Unquoted, shell-expanded `*`/`**`-prefixed globs in ordinary pathname positions (e.g., `wc -l docs/*.md`) never collide with dotfile-anchored patterns such as `.env.*`, because shell expansion does not match leading dots. Everywhere else the conservative overlap check stays in force: quoted values, and values the receiving program interprets as patterns — `find -name`/`-path`/`-regex`, `grep`/`rg --include`/`--exclude`/`--glob`, `tar`/`rsync --exclude`/`--filter`, and Git pathspecs after `--` — match leading dots, and the shell passes unmatched patterns through unchanged. | Avoid reading, editing, grepping, or printing the protected file; work on a non-protected file. Adjust `blockedFilePatterns`/`secrets.protectedFiles` only when intentional. |
| `PRIVACY_BROAD_SEARCH` | A root-wide search or glob is attempted while `broadSearchFromRoot` is true: bare `grep`/`rg`, root path, root listing glob (`**/*`, `*`), recursive root `grep`/`find`/`tree`/`du`/`ls`, traversal glob, or invalid glob fallback. | Scope the search to a specific safe subdirectory (for example `src/**/*.jsx`) or add an explicit path. Set `broadSearchFromRoot: false` only if broad searches are intended. |
| `PRIVACY_PROMPT_LEAK` | A subagent prompt field (prompt/instructions/message/task/description/text/content) contains a protected path with a non-placeholder segment, a blocked-file path, a 16–22 digit numeric ID, a matching credential token (when `secrets.tokenPatterns` is on), a timestamped log line, a bracketed log level, or an HTTP request line. | Keep prompts clean and synthetic: use placeholders such as `<item>`, `{id}`, `private-data/{item}/...`; do not paste real IDs, credentials, or log lines. State rules without naming a protected location, or disable `promptLeak.enabled`/adjust lists if intentional. |
| `PRIVACY_LOCAL_HTTP` | A webfetch URL or shell `curl`/`wget` target has a hostname or address literal classified as localhost, `*.localhost`, `*.local`, `*.internal`, a Docker host alias, or a loopback/private/link-local/CGNAT address, and its exact origin is not in `localHttp.allowedOrigins`, while `localHttp.enabled` is true. No DNS lookup is performed. | Use an external URL, add the exact HTTP(S) origin (scheme + host + port, no path/query/fragment/credentials) to `localHttp.allowedOrigins`, or set `localHttp.enabled: false` if local HTTP is intentionally allowed. |

## Tests and CI

The suite uses only synthetic fixtures and temporary directories. It does not require real project data, live databases, or network access.

Run the unit tests with Node 24 or newer (the package declares `node >= 22`):

```sh
node --test
```

`npm test` runs the same command. The tests cover configuration validation and presets, the plugin lifecycle and fallback degradation on invalid configuration, session continuation bindings, model bindings, shell parsing and policy toggles, and privacy checks (including symlink, prompt, and shell-glob/dotfile cases).

A Node smoke test is available as:

```sh
npm run smoke
```

It runs OpenCode 2.5.1 with a fake provider against synthetic temporary projects. It needs no real credentials, project data, or model network calls. The executable is discovered on `PATH`; set `OPENCODE_BIN` to the actual binary when a launcher depends on the user's home directory, since the smoke test uses an isolated home.

CI is defined in `.github/workflows/ci.yml`: on pushes to `main` and pull requests it runs Node 24 and `npm test`.

## Boundaries and responsibility

- **Not a sandbox or permission boundary.** Guardrails inspect tool-call inputs, configuration and selected package manifest script definitions. They do not isolate processes, filesystems, or networks, and they do not replace OS permissions, containerization, backups, or human review.
- **Only known tools and hooks.** Checks run in `execute.before` (and the session guard records completed spawns in `execute.after`). Only recognized tool names/aliases are inspected; other tools pass through. Shell checks in the plugin apply to the `shell` tool. Arbitrary script files, binaries, environment files, and runtime behavior are not inspected, and deliberate bypasses are not detected.
- **Heuristic shell and text analysis.** The shell parser recognizes common constructs, wrappers, nested shells, and composed commands, but it is not a complete POSIX shell interpreter. Privacy checks use path normalization, realpath/symlink resolution where files exist, and pattern matching; they cannot guarantee that every alias or encoding is detected.
- **Deterministic and local.** Rule checks are deterministic. The plugin never contacts `baseUrl` or any model provider, and errors never include configuration or input values.
- **Session state is ephemeral.** Subagent continuation bindings exist only in memory until plugin cleanup, reload, or process restart. Restarting resets the recorded children.
- **User responsibility.** You own the configuration, the allowed tool set, and the review of agent actions. Test your configuration against your project before relying on it, and keep the guardrails aligned with your real permissions and workflow. The software is provided under the MIT license, without warranty.

## License

MIT. See `LICENSE`.
