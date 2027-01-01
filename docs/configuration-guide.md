# Configuration guide

The plugin reads strict JSON once at setup. Start small, test with synthetic inputs, and reload OpenCode after each change.

## First configuration

Create `.opencode/guardrails.json` in the host project:

```json
{
  "$schema": "./plugins/opencode-guardrails/schema/guardrails.schema.json",
  "version": 1
}
```

The schema path is relative to the configuration file for editors that support local JSON schemas. `$schema` is optional; when present it must be a string, and the runtime otherwise ignores its value. The file itself is mandatory; unknown keys, invalid types, malformed JSON, and missing or unsupported `version` fail validation.

The plugin searches upward from OpenCode's `location.directory` for the nearest `.opencode/guardrails.json`, without stopping at a Git boundary. That directory becomes the policy root. If no file is found, the starting directory is used and loading fails; it does not fall back to another default policy. Nested projects and worktrees should therefore deliberately place or inherit a configuration.

## Defaults without a preset

| Group | Defaults and effect |
| --- | --- |
| `sessions` | Enabled; `maxContinuations: 1`, allowed range 0–5. |
| `shell` | Enabled; absolute existing workdir and root confinement required; registered worktrees under `.worktrees` allowed; substitution, compound constructs, eval and Git stash forbidden. |
| `commands` | Enabled; `packageDir: "."`; manager, forbidden-manager and allowed-script lists empty; `runner: null`. An empty allowlist does not grant package-manager commands. |
| `privacy` | Enabled; blocked path components and file patterns empty; broad root search blocked; local HTTP protection enabled with no allowed origins; secrets and prompt-leak checks enabled, with no extra protected files and token patterns enabled. |
| `models` | Disabled; bindings empty. |
| `localAccess` | Absent (`config.localAccess` is `undefined`); presence enables an explicit local-access block. |

These are not a complete security policy: in particular, no project-specific paths are protected by the empty lists. Review all rules for your environment. The schema describes field types; runtime validation remains authoritative.

## Local access

An optional top-level `localAccess` object declares explicit local model, service and log locations. Presence enables the block; omitting it leaves `config.localAccess` undefined and preserves existing configurations. When present, all four keys are required and nonempty:

```json
{
  "version": 1,
  "localAccess": {
    "models": ["local-provider/model-a"],
    "baseURL": "http://127.0.0.1:1234/v1",
    "logRoots": ["/tmp/opencode/logs"],
    "liveOrigins": ["http://127.0.0.1:5173"]
  }
}
```

- `models`: exact `provider/model` strings without whitespace or wildcards.
- `baseURL`: plain `http://` loopback literal (`127.0.0.0/8` or `[::1]`) with an explicit valid port, no credentials, query or fragment, and an optional `/v1` endpoint.
- `logRoots`: absolute POSIX directories without traversal, wildcards, unsafe encodings or protected file names.
- `liveOrigins`: exact loopback `http://` origins with explicit ports and no credentials, path, query or fragment.

`localAccess` cannot be combined with weakened privacy protections: `privacy.enabled: false`, `privacy.promptLeak.enabled: false` (prompt-leak checks off), `privacy.localHttp.enabled: false` (local HTTP protection off), or a non-empty `privacy.localHttp.allowedOrigins` list are all rejected. Runtime validation rejects any missing, empty, unknown or malformed field with a pointer-only `GUARDRAILS_CONFIG_INVALID` error. The block is validated and frozen policy metadata for consumers; this plugin does not contact the URLs or read model or log contents.

## Adjust deliberately

1. Set only the fields you need. `extends` selects a built-in preset by exact name, but inspect its contents before use: presets may embed policies inappropriate for your project.
2. Objects merge recursively over the preset; arrays replace rather than append. A scalar or `null` replaces its previous value, then validation applies. For example, `commands.runner: null` removes a preset runner; `null` is not accepted for ordinary object groups.
3. Restrict paths with `privacy.blockedPathComponents`, `privacy.blockedFilePatterns`, or `privacy.secrets.protectedFiles`. File globs match individual path components, not complete paths: `private/*.key` does **not** protect `private/sample.key`. Use `*.key` to match key-named components anywhere, or block the `private` component to protect that directory. Globs are case-insensitive and support `*` (not `/`), `**`, `?`, character classes and backslash escapes; malformed patterns are rejected.
4. For local HTTP exceptions, list exact HTTP(S) origins in `privacy.localHttp.allowedOrigins`, without credentials, paths beyond `/`, query or fragment. Matching normalizes the origin. Local-host detection is syntactic and does not resolve DNS; a hostname resolving to a private address is not necessarily detected.
5. Configure command policy as a unit: `allowedManagers` contains argument-prefix arrays, `forbiddenManagers` is checked first, and `allowedScripts` restricts script and lifecycle names. The built-in manager deny-by-default covers `npm`, `npx`, `yarn`, `pnpm`, `bun`, `bunx`, and `corepack`; it is not a universal shell-command allowlist. For example, `pip install` is not denied merely because `pip` is absent from `allowedManagers`, although runner and other applicable checks may reject it. `packageDir` is relative to the effective checkout root. An active `runner` uses `commands` prefix arrays, `packageDirs`, and `wrappedScripts`; invoke it as `<runner> -- <inner command>`. Runner wrapping does not bypass manager or script restrictions. `runner: null` removes wrapping requirements, not those restrictions. `commands.enabled: false` skips command policy, while shell basics remain; `shell.enabled: false` skips shell checks including command policy.
6. If using model bindings, each item requires `match`, a nonempty `allowedModels` array, and `baseUrl`, an HTTP(S) URL. Matching is a case-insensitive substring of recognized agent/model fields; allowed model values are exact and case-sensitive, and all matching bindings apply. `baseUrl` is validated metadata only: it is neither contacted nor compared with the call, and does not configure networking.

See [architecture](architecture.md) for enforcement boundaries and [troubleshooting](troubleshooting.md) for validation and verification.
