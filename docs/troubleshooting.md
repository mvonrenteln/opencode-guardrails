# Troubleshooting

## Configuration and loading

* Rejection messages start with the rule ID, followed by `: ` and one short cause sentence. Match tooling on the rule-ID prefix before the first `: `. The explanation never echoes values from the rejected call.
* `GUARDRAILS_CONFIG_INVALID:` with an empty pointer means the file could not be read or parsed, or a file-level validation failed. Check that the nearest `.opencode/guardrails.json` exists and is strict JSON with `"version": 1`.
* A pointer suffix such as `/shell/enabled` identifies the invalid field as a JSON Pointer. Check spelling, type and supported keys against the schema shipped with the pinned plugin. Preset overrides are validated after merging.
* `GUARDRAILS_ROOT_MISSING` means OpenCode did not provide a usable project directory to setup.
* After correcting the file, reload or restart OpenCode: active hooks retain their original snapshot, including an invalid one. Confirm the plugin actually loaded; an absent plugin does not reject tool calls. Check submodule initialization and the project-plugin loader location.
* An unexpected root may be caused by a nearer ancestor configuration. The search continues past Git boundaries.

## Host-project verification

After starting or reloading OpenCode in the host project, use its `shell` tool for both calls below. Replace the example workdir in each JSON input with the same **existing absolute host-project root**. These calls are harmless even if the plugin is absent. This check assumes the default configuration from the configuration guide: shell checks are enabled and command substitution is forbidden. If your policy differs, use an equivalent known allowed and denied pair for that policy.

1. Allowed call: `{"command":"echo guardrails-check","workdir":"/absolute/path/to/host-project"}`. Expect successful output `guardrails-check`.
2. Denied call: `{"command":"echo $(printf guardrails-check)","workdir":"/absolute/path/to/host-project"}`. Expect a tool error with rule identifier `SHELL_COMMAND_SUBSTITUTION_FORBIDDEN`, not command output.

Confirm both results in the actual host session. An allowed call alone proves nothing: if the plugin is unloaded, the denied call can execute and print `guardrails-check` too. A different rejection (including an OpenCode permission denial) does not prove this rule ran. If the expected identifier is missing, do not treat the host as protected; check loading, configuration and reload, then repeat. The isolated smoke test below cannot establish that the plugin is loaded in the host project.

## Rejected calls

Check the rule identifier and use synthetic, non-sensitive inputs when reproducing. For shell calls, verify the existing absolute `workdir`, checkout confinement, forbidden constructs, manager prefix, package directory, allowed script and runner wrapper. Disabling `commands` does not disable shell basics; disabling `shell` also disables its command checks. Privacy checks still run independently.

An unknown or mismatched child session after reload is expected: session bindings are in memory. Start a new child instead of assuming an old binding survived. A model binding checks supplied identifiers, not connectivity or the actual endpoint. For local HTTP blocks, compare the exact normalized origin; hostname classification does not do DNS lookups.

## Isolated smoke test

From the plugin checkout, use Node.js 22 or newer and an executable OpenCode **2.5.1** binary. Set `OPENCODE_BIN` to its absolute path if it is not in the harness's built-in candidate locations:

```sh
OPENCODE_BIN=/absolute/path/to/opencode node scripts/smoke.mjs
```

The harness checks the exact version, creates isolated temporary project and HOME/XDG directories, copies the plugin, and runs a fake provider on loopback. It does not use a real model. It runs three scenarios: a control without the plugin proving the forbidden synthetic command executes, a guarded run proving it is blocked while an allowed command works and the CLI session can be resumed, and an invalid-config run proving fail-closed rejection. Resuming the CLI session does not test guarded subagent continuation. It reports `SMOKE_RESULT=PASS` and exits 0 only when all checks pass; failures exit 1. Once the temporary root has been created, failures retain it; early failures before its creation retain no temporary files. `--keep` also retains the root on success; `--timeout SECONDS` adjusts the scenario timeout and `--config FILE` supplies the guarded/control configuration. A custom configuration must support the harness's expected checks or the result may fail for policy differences.

The harness tests its copied checkout and specific synthetic scenarios, not every rule or a separately running installation. Investigate retained artifacts locally and avoid publishing sensitive information.
