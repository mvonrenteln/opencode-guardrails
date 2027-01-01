function deepFreeze(value) {
  if (value === null || typeof value !== "object") return value;
  for (const nested of Object.values(value)) deepFreeze(nested);
  return Object.freeze(value);
}

const DEFAULT_SESSIONS = {
  enabled: true,
  maxContinuations: 1,
};

const DEFAULT_SHELL = {
  enabled: true,
  requireAbsoluteWorkdir: true,
  confineToRoot: true,
  allowRegisteredWorktrees: true,
  worktreeDir: ".worktrees",
  forbid: ["substitution", "compound", "eval", "git-stash"],
};

const GENERIC_PRIVACY = {
  enabled: true,
  blockedPathComponents: [],
  blockedFilePatterns: [],
  broadSearchFromRoot: true,
  localHttp: { enabled: true, allowedOrigins: [] },
  secrets: { enabled: true, protectedFiles: [], tokenPatterns: true },
  promptLeak: { enabled: true },
};

const DISABLED_MODELS = {
  enabled: false,
  bindings: [],
};

export const PRESETS = deepFreeze({
  "npm-basic": {
    version: 1,
    sessions: DEFAULT_SESSIONS,
    shell: DEFAULT_SHELL,
    commands: {
      enabled: true,
      packageDir: ".",
      allowedManagers: [["npm"]],
      forbiddenManagers: ["npx", "yarn", "pnpm", "bun", "bunx", "corepack"],
      allowedScripts: [
        "test",
        "check",
        "lint",
        "lint:fix",
        "build",
        "dev",
        "preview",
        "typecheck",
        "install",
        "ci",
      ],
      runner: null,
    },
    privacy: GENERIC_PRIVACY,
    models: DISABLED_MODELS,
  },
});

export const PRESET_NAMES = Object.freeze(Object.keys(PRESETS));

// Conservative built-in configuration for projects whose .opencode/guardrails.json
// is missing or invalid. It keeps generic secret protection, local-HTTP blocking,
// prompt-leak checks, and shell confinement active, and relaxes the absolute-workdir
// requirement, so repair work (git, fixing the configuration) stays possible instead
// of deadlocking every tool call.
export const FALLBACK = deepFreeze({
  version: 1,
  sessions: DEFAULT_SESSIONS,
  shell: {
    ...DEFAULT_SHELL,
    requireAbsoluteWorkdir: false,
  },
  commands: {
    enabled: true,
    packageDir: ".",
    allowedManagers: [],
    forbiddenManagers: [],
    allowedScripts: [],
    runner: null,
  },
  privacy: {
    ...GENERIC_PRIVACY,
    secrets: {
      enabled: true,
      protectedFiles: [".env", ".env.*", "*.pem", "*.key"],
      tokenPatterns: true,
    },
  },
  models: DISABLED_MODELS,
});
