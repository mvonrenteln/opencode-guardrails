# Architecture and enforcement boundaries

OpenCode calls the plugin around tool execution. The plugin decides whether recognized inputs may proceed; it does not monitor the machine or independently execute tools.

```text
OpenCode -> before hook -> privacy -> shell or subagent checks -> tool
         <- after hook  <- completed subagent result
```

At setup, the plugin finds the nearest configuration, validates and freezes a snapshot, then registers `execute.before` and `execute.after`. Privacy runs first; shell checks apply to the `shell` tool, and model and session checks to `subagent`. Cleanup clears session state and disposes registrations. A registration failure disposes earlier registrations and propagates the error.

When configuration is invalid, an installed plugin registers a before hook that rejects every tool call with `GUARDRAILS_CONFIG_INVALID:` and, where available, a JSON Pointer. A missing root location prevents setup. Neither case protects calls if the plugin is missing, fails to load, is disabled, or is removed. Reload is needed to pick up configuration changes.

Shell policy parses structured commands and checks workdir, selected constructs, package managers and runners. It is not a full shell interpreter. Root confinement applies to working directories and recognized directory-changing options, not arbitrary file arguments or redirects. Privacy independently checks recognized tool aliases and input shapes, paths, some network targets and prompt patterns; unknown tools are not inspected. Pattern-based detection can miss cases or reject benign inputs. Local HTTP detection does not perform DNS resolution. Use OS permissions and network controls for stronger boundaries.

Session state records completed child bindings in memory only, limited to 10,000 entries with oldest eviction. Continuations require matching parent and roles, and reserve a slot before execution, including failed attempts. Restart or reload clears bindings, so an earlier child cannot be continued through the new guard instance. Model checks inspect recognized string fields on subagent calls; they do not prove which service actually receives a request.
