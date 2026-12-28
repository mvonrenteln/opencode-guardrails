# Installation

The plugin checks supported tool calls inside OpenCode; it is not an operating-system sandbox. Install it separately in every project that needs it.

## Install in an existing Git project

1. Install Node.js 22 or later, Git, and a compatible OpenCode V2 installation. The included integration smoke harness specifically requires OpenCode 2.5.1.
2. From the host project root, add this repository using its actual Git URL:

   ```sh
   git submodule add <repository-url> .opencode/plugins/opencode-guardrails
   git submodule update --init --recursive
   ```

3. Create `.opencode/guardrails.json` following the [configuration guide](configuration-guide.md). OpenCode V2 can discover the package exports when available; `index.ts` reexports the plugin and is not the sole entry point.
4. Commit both `.gitmodules` and the submodule gitlink, together with your configuration. Start or reload OpenCode in the project and run the [host-project verification](troubleshooting.md#host-project-verification) before relying on its checks.
5. Also test using synthetic data and the [smoke harness](troubleshooting.md#isolated-smoke-test). A successful smoke test verifies the copied plugin, not the host installation.

## Clone, update, and roll back

For a fresh clone use `git clone --recurse-submodules <host-repository-url>`, or run `git submodule update --init --recursive` in an existing clone. Without initialization the loader can be absent, so no guard is active.

The host commit pins the submodule revision. To update, check out a reviewed revision within the submodule, run the tests and smoke test, then commit the changed gitlink in the host project. To roll back, check out the previously recorded submodule commit, update the host gitlink, and reload OpenCode. Coordinate configuration and schema changes with the pinned revision; test the rollback rather than assuming a newer configuration is compatible.

The schema used for editor hints is inside the pinned submodule. Avoid relying on an independently updated copy.
