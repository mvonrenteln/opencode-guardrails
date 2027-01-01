import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";

import { validateConfig } from "../src/config.mjs";
import { checkShell } from "../src/rules/shell.mjs";

const fixtureInput = {
  version: 1,
  extends: "npm-basic",
  commands: {
    packageDir: "parcel",
    allowedManagers: [["orbit", "pkg"]],
    forbiddenManagers: ["npm", "npx", "yarn", "pnpm", "bun", "bunx"],
    allowedScripts: ["verify", "assemble", "install", "inspect", "examine", "polish", "polish:apply", "audit:canvas", "probe:red", "probe:blue", "serve", "showcase", "evil", "fake"],
    runner: {
      enabled: true,
      commands: [["task-gate"], ["node", "machinery/task-gate.mjs", "--"]],
      packageDirs: ["parcel"],
      wrappedScripts: ["verify", "assemble", "inspect", "examine", "polish", "polish:apply", "audit:canvas", "probe:red", "probe:blue", "evil", "fake"],
    },
  },
};

function fixture(overrides = {}) {
  return validateConfig({
    ...fixtureInput,
    ...overrides,
    commands: {
      ...fixtureInput.commands,
      ...overrides.commands,
      ...(overrides.commands?.runner && { runner: { ...fixtureInput.commands.runner, ...overrides.commands.runner } }),
    },
  });
}
const fixtureConfig = fixture();
const npmBasicConfig = validateConfig({ version: 1, extends: "npm-basic" });

const base = mkdtempSync(join(tmpdir(), "shell-guard-test-"));
const root = join(base, "root");
const parcelDir = join(root, "parcel");
const srcDir = join(root, "src");
const outsideDir = join(base, "outside");
const siblingDir = join(base, "root-evil");

function packageScripts() {
  return {
    serve: "star-view --live",
    showcase: "star-view --gallery",
    assemble: "node ../machinery/task-gate.mjs -- node samples/assemble.mjs",
    verify: "node ../machinery/task-gate.mjs -- node --test samples/verify.mjs",
    inspect: "node ../machinery/task-gate.mjs -- node samples/inspect.mjs",
    examine: "node ../machinery/task-gate.mjs -- node samples/examine.mjs",
    polish: "node ../machinery/task-gate.mjs -- node samples/polish.mjs",
    "polish:apply": "node ../machinery/task-gate.mjs -- node samples/polish.mjs --apply",
    "audit:canvas": "node ../machinery/task-gate.mjs -- node samples/canvas.mjs",
    "probe:red": "node ../machinery/task-gate.mjs -- node samples/red.mjs",
    "probe:blue": "node ../machinery/task-gate.mjs -- node samples/blue.mjs",
    "verify:watch": "watcher",
    evil: "node ../machinery/task-gate.mjs -- true && git stash",
    fake: "node ../machinery/task-gate.mjs node --test samples/x.mjs",
  };
}

before(() => {
  mkdirSync(parcelDir, { recursive: true });
  mkdirSync(join(root, "machinery"), { recursive: true });
  mkdirSync(srcDir, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  mkdirSync(siblingDir, { recursive: true });
  writeFileSync(join(root, "machinery", "task-gate.mjs"), "");
  writeFileSync(
    join(parcelDir, "package.json"),
    JSON.stringify({ name: "fixture", private: true, scripts: packageScripts() }, null, 2),
  );
  symlinkSync(outsideDir, join(root, "escape"));
  symlinkSync(srcDir, join(root, "inside-link"));
});

after(() => {
  rmSync(base, { recursive: true, force: true });
});

function allows(command, workdir = root, config = fixtureConfig) {
  assert.equal(checkShell({ command, workdir }, root, config), undefined);
}

function denies(command, rule, workdir = root, config = fixtureConfig) {
  assert.throws(
    () => checkShell({ command, workdir }, root, config),
    (error) => {
      assert.ok(
        error.message === rule || error.message.startsWith(`${rule}: `),
        `expected rule prefix ${rule}, got: ${error.message}`,
      );
      return true;
    },
  );
}

describe("input and workdir validation", () => {
  test("accepts the worktree root, a nested directory, and an in-tree symlink", () => {
    allows("ls");
    allows("ls", srcDir);
    allows("ls", join(root, "inside-link"));
  });

  test("rejects malformed input", () => {
    assert.throws(() => checkShell(null, root, fixtureConfig), { message: /^SHELL_INPUT_INVALID: / });
    assert.throws(() => checkShell({ command: 1, workdir: root }, root, fixtureConfig), { message: /^SHELL_INPUT_INVALID: / });
    assert.throws(() => checkShell({ command: "ls", workdir: root }, "relative/root", fixtureConfig), {
      message: /^SHELL_INPUT_INVALID: /,
    });
    assert.throws(() => checkShell({ command: "ls", workdir: root }, join(base, "missing-root"), fixtureConfig), {
      message: /^SHELL_INPUT_INVALID: /,
    });
  });

  test("explains a missing workdir parameter instead of a bare rule ID", () => {
    assert.throws(
      () => checkShell({ command: "echo hello" }, root, fixtureConfig),
      (error) => {
        assert.equal(error.message, 'SHELL_INPUT_INVALID: "workdir" parameter is missing');
        assert.ok(!error.message.includes("echo hello"));
        assert.ok(!error.message.includes(root));
        return true;
      },
    );
  });

  test("explains non-string command and wrong-typed or relative workdir", () => {
    assert.throws(() => checkShell({ workdir: root }, root, fixtureConfig), (error) => {
      assert.equal(error.message, 'SHELL_INPUT_INVALID: "command" is missing or not a string');
      return true;
    });
    assert.throws(() => checkShell({ command: "ls", workdir: 42 }, root, fixtureConfig), (error) => {
      assert.equal(error.message, 'SHELL_INPUT_INVALID: "workdir" is not a string');
      assert.ok(!error.message.includes("42"));
      return true;
    });
    assert.throws(() => checkShell({ command: "ls", workdir: "some/relative/dir" }, root, fixtureConfig), (error) => {
      assert.equal(error.message, 'SHELL_WORKDIR_INVALID: "workdir" must be an absolute path');
      assert.ok(!error.message.includes("some/relative/dir"));
      return true;
    });
    assert.throws(() => checkShell({ command: "ls", workdir: join(root, "missing-dir") }, root, fixtureConfig), (error) => {
      assert.equal(error.message, 'SHELL_WORKDIR_INVALID: "workdir" does not exist');
      assert.ok(!error.message.includes("missing-dir"));
      return true;
    });
  });

  test("rejects relative, missing, and file workdirs", () => {
    denies("ls", "SHELL_WORKDIR_INVALID", "parcel");
    denies("ls", "SHELL_WORKDIR_INVALID", join(root, "missing"));
    denies("ls", "SHELL_WORKDIR_INVALID", join(parcelDir, "package.json"));
  });

  test("rejects workdirs outside the assigned worktree", () => {
    denies("ls", "SHELL_WORKDIR_OUTSIDE_ROOT", outsideDir);
    denies("ls", "SHELL_WORKDIR_OUTSIDE_ROOT", siblingDir);
    denies("ls", "SHELL_WORKDIR_OUTSIDE_ROOT", join(root, "..", "outside"));
    denies("ls", "SHELL_WORKDIR_OUTSIDE_ROOT", join(root, "escape"));
  });

  test("tracks cd and rejects escaping the worktree", () => {
    allows("cd parcel && orbit pkg verify");
    denies("cd .. && ls", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("cd /tmp && ls", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("cd missing && ls", "SHELL_WORKDIR_INVALID");
  });
});

describe("coordinator with linked worktrees", () => {
  const trees = join(root, ".worktrees");
  const linked = join(trees, "package");
  const linkedParcel = join(linked, "parcel");
  const sibling = join(trees, "package-other");
  const customTrees = join(root, "agents", "worktrees");
  const customLinked = join(customTrees, "package-custom");
  const customLinkedParcel = join(customLinked, "parcel");

  before(() => {
    const git = (...args) => execFileSync("git", args, {
      cwd: root,
      env: { PATH: process.env.PATH, HOME: base, GIT_CONFIG_NOSYSTEM: "1" },
    });
    git("init", "-q");
    git("add", "parcel/package.json", "machinery/task-gate.mjs");
    git("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture");
    git("worktree", "add", "-q", "--detach", linked);
    git("worktree", "add", "-q", "--detach", sibling);
    mkdirSync(customTrees, { recursive: true });
    git("worktree", "add", "-q", "--detach", customLinked);
    writeFileSync(join(linkedParcel, "package.json"), JSON.stringify({
      scripts: { verify: packageScripts().verify, assemble: "vite build" },
    }));
  });

  test("checks the linked parcel package and its own runner", () => {
    allows("orbit pkg verify", linkedParcel);
    allows("orbit pkg --dir parcel verify", linked);
    denies("orbit pkg assemble", "SHELL_RUNNER_REQUIRED", linkedParcel);
  });

  test("validates the linked runner's arguments and inner command", () => {
    allows("node machinery/task-gate.mjs -- node --test x.mjs", linked);
    denies("node machinery/task-gate.mjs node --test x.mjs", "SHELL_RUNNER_ARGUMENTS_INVALID", linked);
    denies("node ../machinery/task-gate.mjs -- git stash", "SHELL_GIT_STASH_FORBIDDEN", linkedParcel);
  });

  test("rejects unregistered directories even with a copied Git pointer", () => {
    const fake = join(trees, "fake");
    mkdirSync(join(fake, "parcel"), { recursive: true });
    mkdirSync(join(fake, "machinery"));
    copyFileSync(join(linked, "machinery", "task-gate.mjs"), join(fake, "machinery", "task-gate.mjs"));
    copyFileSync(join(linkedParcel, "package.json"), join(fake, "parcel", "package.json"));
    copyFileSync(join(linked, ".git"), join(fake, ".git"));
    denies("orbit pkg verify", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", join(fake, "parcel"));
    denies("node machinery/task-gate.mjs -- node --test x.mjs", "SHELL_RUNNER_REQUIRED", fake);
  });

  test("keeps a linked invocation inside its own checkout", () => {
    denies("cd ../package-other && git status", "SHELL_WORKDIR_OUTSIDE_ROOT", linked);
    denies("orbit pkg -C ../../parcel verify", "SHELL_WORKDIR_OUTSIDE_ROOT", linked);
    denies("node ../package-other/machinery/task-gate.mjs -- true", "SHELL_RUNNER_REQUIRED", linked);
    assert.throws(() => checkShell({ command: "orbit pkg verify", workdir: linkedParcel }, sibling, fixtureConfig), {
      message: /^SHELL_WORKDIR_OUTSIDE_ROOT: /,
    });
  });

  test("rejects symlinks into another checkout for workdir, package and runner", () => {
    symlinkSync(linkedParcel, join(sibling, "redirect"));
    denies("orbit pkg verify", "SHELL_WORKDIR_OUTSIDE_ROOT", join(sibling, "redirect"));
    denies("env -C redirect/../parcel orbit pkg test", "SHELL_WORKDIR_OUTSIDE_ROOT", sibling);
    denies("./redirect/../machinery/task-gate.mjs -- true", "SHELL_RUNNER_REQUIRED", sibling);
    const manifest = join(sibling, "parcel", "package.json");
    allows("orbit pkg verify", join(sibling, "parcel"));
    allows("task-gate -- orbit pkg verify", join(sibling, "parcel"));
    rmSync(manifest);
    symlinkSync(join(linkedParcel, "package.json"), manifest);
    denies("orbit pkg verify", "SHELL_RUNNER_REQUIRED", join(sibling, "parcel"));
    denies("task-gate -- orbit pkg verify", "SHELL_RUNNER_REQUIRED", join(sibling, "parcel"));
    const runner = join(sibling, "machinery", "task-gate.mjs");
    rmSync(runner);
    symlinkSync(join(linked, "machinery", "task-gate.mjs"), runner);
    denies("node machinery/task-gate.mjs -- true", "SHELL_RUNNER_REQUIRED", sibling);
  });

  test("disables linked checkout recognition when allowRegisteredWorktrees is false", () => {
    const config = fixture({
      shell: { allowRegisteredWorktrees: false },
    });
    allows("ls", linked, config);
    denies("orbit pkg verify", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", linkedParcel, config);
    denies("orbit pkg --dir parcel verify", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", linked, config);
    denies("node machinery/task-gate.mjs -- node --test x.mjs", "SHELL_RUNNER_REQUIRED", linked, config);
  });

  test("recognizes registered worktrees below a custom nested worktreeDir", () => {
    const customConfig = fixture({
      shell: { worktreeDir: "agents/worktrees" },
    });
    allows("orbit pkg verify", customLinkedParcel, customConfig);
    allows("orbit pkg --dir parcel verify", customLinked, customConfig);
    allows("node machinery/task-gate.mjs -- node --test x.mjs", customLinked, customConfig);
    denies("orbit pkg verify", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", customLinkedParcel);
    const disabledConfig = fixture({
      shell: { worktreeDir: "agents/worktrees", allowRegisteredWorktrees: false },
    });
    denies(
      "orbit pkg verify",
      "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID",
      customLinkedParcel,
      disabledConfig,
    );
    denies(
      "node machinery/task-gate.mjs -- node --test x.mjs",
      "SHELL_RUNNER_REQUIRED",
      customLinked,
      disabledConfig,
    );
  });
});

describe("git stash", () => {
  test("rejects stash invocations regardless of global git options", () => {
    denies("git stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("git stash push -m wip", "SHELL_GIT_STASH_FORBIDDEN");
    denies("git -C parcel stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("git --no-pager stash list", "SHELL_GIT_STASH_FORBIDDEN");
    denies("git -c user.name=x stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("git --git-dir=.git stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("git status && git stash", "SHELL_GIT_STASH_FORBIDDEN");
  });

  test("allows stash words outside the git subcommand position", () => {
    allows("git status");
    allows('git commit -m "git stash"');
    allows("echo git stash");
    allows('rg "git stash" tools');
  });

  test("rejects git directory overrides outside the worktree", () => {
    denies("git -C ../anderer-worktree reset --hard", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("git -C parcel -C ../../outside reset --hard", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("git -C /tmp reset --hard", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("git --work-tree=../anderer-worktree reset --hard", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("git -C missing reset --hard", "SHELL_WORKDIR_INVALID");
    allows("git -C parcel status");
  });

  test("only -C changes the directory used for subsequent Git options", () => {
    denies("git --work-tree=parcel -C .. status", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("git --work-tree .. -C .. status", "SHELL_WORKDIR_OUTSIDE_ROOT", parcelDir);
    allows("git --work-tree=.. -C parcel status");
    allows("git -C parcel --work-tree parcel -C .. status");
  });
});

describe("runner enforcement", () => {
  test("allows both runner forms and validates the wrapped command", () => {
    allows("task-gate -- node --test specimens/sample.test.mjs");
    allows("node machinery/task-gate.mjs -- node --test specimens/sample.test.mjs");
    allows("/usr/local/bin/task-gate -- /opt/example/venv/bin/python -m unittest discover -s backend");
    allows("node ../machinery/task-gate.mjs -- node --test specimens/sample.test.mjs", parcelDir);
    allows("node machinery/task-gate.mjs -- orbit pkg --dir parcel install");
    allows("cd parcel && node ../machinery/task-gate.mjs -- node --test x.mjs");
  });

  test("rejects malformed runner invocations and forbidden inner commands", () => {
    denies("task-gate node --test tools/x.mjs", "SHELL_RUNNER_ARGUMENTS_INVALID");
    denies("node machinery/task-gate.mjs node --test tools/x.mjs", "SHELL_RUNNER_ARGUMENTS_INVALID");
    denies("task-gate --", "SHELL_RUNNER_ARGUMENTS_INVALID");
    denies("node machinery/task-gate.mjs --", "SHELL_RUNNER_ARGUMENTS_INVALID");
    denies("task-gate -- git stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("task-gate -- orbit pkg exec git stash", "SHELL_GIT_STASH_FORBIDDEN", parcelDir);
    denies("task-gate -- orbit pkg --dir parcel exec git stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("task-gate -- orbit pkg x git stash", "SHELL_GIT_STASH_FORBIDDEN", parcelDir);
    allows("task-gate -- orbit pkg exec vitest run", parcelDir);
    allows("task-gate -- sh -c 'vitest run'");
  });

  test("rejects direct frontend test, typecheck, lint-built, and browser tools", () => {
    denies("vitest run", "SHELL_RUNNER_REQUIRED");
    denies("vitest", "SHELL_RUNNER_REQUIRED");
    denies("node node_modules/vitest/vitest.mjs run", "SHELL_RUNNER_REQUIRED", join(root, "parcel"));
    denies("tsc --noEmit", "SHELL_RUNNER_REQUIRED");
    denies("node node_modules/typescript/bin/tsc --noEmit", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("playwright test", "SHELL_RUNNER_REQUIRED");
    denies("node node_modules/@playwright/test/cli.js test e2e", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("node node_modules/playwright/cli.js test", "SHELL_RUNNER_REQUIRED", parcelDir);
    allows("task-gate -- node node_modules/playwright/cli.js test", parcelDir);
    denies("vite build", "SHELL_RUNNER_REQUIRED");
    denies("node node_modules/vite/bin/vite.js build", "SHELL_RUNNER_REQUIRED", parcelDir);
  });

  test("checks Node packages after resolving dot segments", () => {
    denies("node node_modules/./playwright/cli.js test", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("node node_modules/other/../@playwright/test/cli.js test", "SHELL_RUNNER_REQUIRED", parcelDir);
    allows("task-gate -- node node_modules/./playwright/cli.js test", parcelDir);
    allows("node node_modules/playwright/../other/cli.js test", parcelDir);
  });

  test("rejects direct node tests, Python tests, builds, and installs", () => {
    denies("node --test tools/x.test.mjs", "SHELL_RUNNER_REQUIRED");
    denies("python -m unittest discover -s backend", "SHELL_RUNNER_REQUIRED");
    denies("/opt/example/venv/bin/python -m unittest discover -s backend", "SHELL_RUNNER_REQUIRED");
    denies("python3 -m pytest", "SHELL_RUNNER_REQUIRED");
    denies("pytest backend", "SHELL_RUNNER_REQUIRED");
    denies("python -m pip install requests", "SHELL_RUNNER_REQUIRED");
    denies("pip install -r requirements.txt", "SHELL_RUNNER_REQUIRED");
    denies("python -m build", "SHELL_RUNNER_REQUIRED");
    denies("node specimens/sample.test.mjs", "SHELL_RUNNER_REQUIRED");
    denies("python test_nebula.py", "SHELL_RUNNER_REQUIRED");
    allows("python specimens/inspect_nebula.py");
    allows("task-gate -- python -m pip install requests");
    allows("task-gate -- python -m unittest discover -s backend");
  });

  test("rejects JVM builds and tests without the runner", () => {
    denies("./gradlew test", "SHELL_RUNNER_REQUIRED");
    denies("gradle build", "SHELL_RUNNER_REQUIRED");
    denies("mvn test", "SHELL_RUNNER_REQUIRED");
    allows("task-gate -- ./gradlew test");
    allows("task-gate -- gradle build");
    allows("task-gate -- mvn test");
  });

  for (const command of ["sh ./gradlew test", "bash ./mvnw test"]) {
    test(`requires the runner for ${command}`, () => {
      denies(command, "SHELL_RUNNER_REQUIRED");
      allows(`task-gate -- ${command}`);
    });
  }

  test("checks the shell script position after options, not script arguments", () => {
    denies("bash -e -- ./gradlew test", "SHELL_RUNNER_REQUIRED");
    denies("bash -eo pipefail ./mvnw test", "SHELL_RUNNER_REQUIRED");
    allows("sh tools/inspect.sh ./gradlew test");
    allows("bash -s -- ./gradlew test");
  });

  test("rejects forbidden managers and unwrapped manager commands", () => {
    denies("npm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN");
    denies("npx vitest run", "SHELL_PACKAGE_MANAGER_FORBIDDEN");
    denies("yarn test", "SHELL_PACKAGE_MANAGER_FORBIDDEN");
    denies("pnpm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN");
    denies("corepack yarn test", "SHELL_PACKAGE_MANAGER_FORBIDDEN");
    denies("orbit pkg install", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg i", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg add left-pad", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg exec vitest run", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg dlx vitest", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg verify:watch", "SHELL_RUNNER_REQUIRED", parcelDir);
  });

  test("enforces pnpm lifecycle and exec semantics independently of the synthetic manager", () => {
    const pnpmConfig = fixture({
      commands: { allowedManagers: [["corepack", "pnpm"]], forbiddenManagers: ["npm", "npx", "yarn", "pnpm", "bun", "bunx"] },
    });
    for (const command of ["corepack pnpm install", "corepack pnpm i", "corepack pnpm add example-package",
      "corepack pnpm exec vitest run", "corepack pnpm dlx vitest"]) {
      denies(command, "SHELL_RUNNER_REQUIRED", parcelDir, pnpmConfig);
    }
    denies("task-gate -- corepack pnpm exec git stash", "SHELL_GIT_STASH_FORBIDDEN", parcelDir, pnpmConfig);
    allows("task-gate -- corepack pnpm exec vitest run", parcelDir, pnpmConfig);
  });

  test("enforces wrapped pnpm scripts for run and shortcut dispatch", () => {
    const pnpmConfig = fixture({
      commands: { allowedManagers: [["corepack", "pnpm"]], forbiddenManagers: ["npm", "npx", "yarn", "pnpm", "bun", "bunx"] },
    });
    for (const command of ["corepack pnpm run verify", "corepack pnpm verify"]) {
      allows(command, parcelDir, pnpmConfig);
      denies(command, "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, pnpmConfig);
    }
    for (const command of ["corepack pnpm run evil", "corepack pnpm evil", "corepack pnpm run fake", "corepack pnpm fake",
      "corepack pnpm run unknown-script", "corepack pnpm unknown-script"]) {
      denies(command, "SHELL_RUNNER_REQUIRED", parcelDir, pnpmConfig);
    }
  });

  test("allows wrapped package scripts and dev commands only in the matching parcel directory", () => {
    for (const command of [
      "orbit pkg verify",
      "orbit pkg assemble",
      "orbit pkg run polish",
      "orbit pkg run inspect",
      "orbit pkg run examine",
      "orbit pkg run polish:apply",
      "orbit pkg run audit:canvas",
      "orbit pkg run probe:red",
      "orbit pkg probe:blue",
      "orbit pkg verify -- --reporter=dot",
    ]) {
      allows(command, parcelDir);
      denies(command, "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root);
    }
    allows("orbit pkg --dir parcel verify");
    allows("orbit pkg -C parcel verify");
    allows("orbit pkg serve", parcelDir);
    allows("orbit pkg run serve", parcelDir);
    allows("orbit pkg showcase", parcelDir);
    allows("scripts/launch-orbit.sh");
    denies("orbit pkg serve", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID");
  });

  test("rejects package scripts that are not wrapped safely", () => {
    denies("orbit pkg evil", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg fake", "SHELL_RUNNER_REQUIRED", parcelDir);
    denies("orbit pkg unknown-script", "SHELL_RUNNER_REQUIRED", parcelDir);
  });

  test("allows vite dev and non-build commands", () => {
    allows("vite --host 127.0.0.1", parcelDir);
    allows("vite preview", parcelDir);
    allows("node node_modules/vite/bin/vite.js --host 127.0.0.1", parcelDir);
    allows("git status");
    allows("rg foo parcel/src");
    allows("python3 -m ruff check backend/");
    allows("node --check specimens/sample.mjs");
    allows("git status > out.txt 2>&1");
  });
});

describe("structured parsing and composed commands", () => {
  test("checks every command in lists and pipelines", () => {
    denies("echo ok && vitest run", "SHELL_RUNNER_REQUIRED");
    denies("git status; npx vitest", "SHELL_PACKAGE_MANAGER_FORBIDDEN");
    denies("true || node --test tools/x.test.mjs", "SHELL_RUNNER_REQUIRED");
    denies("task-gate -- true | vitest run", "SHELL_RUNNER_REQUIRED");
    denies("task-gate -- true && git stash", "SHELL_GIT_STASH_FORBIDDEN");
    denies("FOO=1 vitest run", "SHELL_RUNNER_REQUIRED");
    denies("env FOO=1 vitest run", "SHELL_RUNNER_REQUIRED");
    denies("env -C .. ls", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("! vitest run", "SHELL_RUNNER_REQUIRED");
    denies("command vitest run", "SHELL_RUNNER_REQUIRED");
    denies("nohup vitest run", "SHELL_RUNNER_REQUIRED");
    denies("timeout 10 vitest run", "SHELL_RUNNER_REQUIRED");
    denies("xargs vitest run", "SHELL_RUNNER_REQUIRED");
    denies("find . -exec vitest run {} \\;", "SHELL_RUNNER_REQUIRED");
  });

  test("rejects dynamic shell constructs that hide commands", () => {
    denies("echo $(vitest run)", "SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
    denies("echo `git stash`", "SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
    denies('echo "$(git stash)"', "SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
    denies("eval 'vitest run'", "SHELL_EVAL_FORBIDDEN");
    denies("(vitest run)", "SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    denies("if true; then vitest run; fi", "SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    denies("for f in *.js; do vitest run; done", "SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    denies("{ vitest run; }", "SHELL_COMPOUND_SYNTAX_FORBIDDEN");
  });

  test("checks nested shells and handles quoted content as data", () => {
    allows("bash -c 'git status'");
    denies("bash -c 'vitest run'", "SHELL_RUNNER_REQUIRED");
    denies('sh -lc "git stash"', "SHELL_GIT_STASH_FORBIDDEN");
    allows('git commit -m "vitest run && git stash"');
    allows('echo "vite build"');
    allows("rg 'task-gate' parcel");
    denies("echo 'unterminated", "SHELL_SYNTAX_INVALID");
  });

  test("env -C given multiple times resolves each value against the env entry cwd", () => {
    allows("env -C parcel -C src ls");
    denies("env -C parcel -C escape ls", "SHELL_WORKDIR_OUTSIDE_ROOT");
    allows("env --chdir=parcel --chdir=src ls");
  });

  test("env -C attached operand resolves against the env entry cwd in mixed repetitions", () => {
    allows("env -Cparcel ls");
    denies("env -Cescape ls", "SHELL_WORKDIR_OUTSIDE_ROOT");
    denies("env --chdir=parcel -C../outside ls", "SHELL_WORKDIR_OUTSIDE_ROOT");
    allows("env -Cparcel -Csrc ls");
  });
});

describe("npm-basic configuration", () => {
  test("allows configured npm scripts and lifecycle commands in the package root", () => {
    allows("npm test", root, npmBasicConfig);
    allows("npm run check", root, npmBasicConfig);
    allows("npm run lint:fix", root, npmBasicConfig);
    allows("npm run build", root, npmBasicConfig);
    allows("npm --prefix . test", root, npmBasicConfig);
    allows("npm install", root, npmBasicConfig);
    allows("npm ci", root, npmBasicConfig);
  });

  test("blocks forbidden managers, wrong package dirs, and unlisted scripts", () => {
    denies("npx vitest run", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, npmBasicConfig);
    denies("pnpm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, npmBasicConfig);
    denies("corepack pnpm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, npmBasicConfig);
    denies("yarn test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, npmBasicConfig);
    denies("npm test", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", parcelDir, npmBasicConfig);
    denies("npm --prefix parcel test", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmBasicConfig);
    denies("npm run evil", "SHELL_RUNNER_REQUIRED", root, npmBasicConfig);
    denies("npm run vitest", "SHELL_RUNNER_REQUIRED", root, npmBasicConfig);
    const restricted = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { allowedScripts: ["test"] },
    });
    denies("npm install", "SHELL_RUNNER_REQUIRED", root, restricted);
  });

  test("rejects package manager directory options placed after the command", () => {
    for (const command of [
      "npm test --prefix parcel",
      "npm test --prefix=parcel",
      "npm test -C parcel",
      "npm test --dir parcel",
      "npm run check --prefix parcel",
    ]) {
      denies(command, "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmBasicConfig);
    }
    denies("npm test --prefix ../outside", "SHELL_WORKDIR_OUTSIDE_ROOT", root, npmBasicConfig);
    allows("npm test --prefix .", root, npmBasicConfig);
    allows("npm install --prefix .", root, npmBasicConfig);
    allows("npm test -- --prefix=parcel", root, npmBasicConfig);
  });

  test("rejects competing package manager directory options", () => {
    denies("npm test --prefix parcel --dir .", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmBasicConfig);
    denies("npm test --prefix . --dir parcel", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmBasicConfig);
    allows("npm test --prefix . --dir .", root, npmBasicConfig);
  });

  test("does not let the -- separator hide a lifecycle subcommand", () => {
    const restricted = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { allowedScripts: ["test"] },
    });
    denies("npm -- install", "SHELL_RUNNER_REQUIRED", root, restricted);
    denies("npm -- uninstall", "SHELL_RUNNER_REQUIRED", root, restricted);
    allows("npm -- test", root, restricted);
    allows("npm -- install", root, npmBasicConfig);
  });

  test("does not require a runner for direct test and build tools", () => {
    for (const command of [
      "vitest run",
      "tsc --noEmit",
      "playwright test",
      "node --test tools/x.test.mjs",
      "pytest",
      "python -m unittest discover -s backend",
      "gradle test",
      "mvn test",
      "vite build",
    ]) {
      allows(command, root, npmBasicConfig);
    }
  });
});

describe("lifecycle commands respect allowedScripts with an active runner", () => {
  const runnerOnlyTest = validateConfig({
    version: 1,
    extends: "npm-basic",
    commands: {
      allowedScripts: ["test"],
      runner: {
        enabled: true,
        commands: [["task-gate"]],
        packageDirs: ["."],
        wrappedScripts: ["test"],
      },
    },
  });

  test("blocks wrapped lifecycle commands not listed in allowedScripts", () => {
    denies("task-gate -- npm uninstall", "SHELL_RUNNER_REQUIRED", root, runnerOnlyTest);
    denies("task-gate -- npm install", "SHELL_RUNNER_REQUIRED", root, runnerOnlyTest);
    denies("task-gate -- npm ci", "SHELL_RUNNER_REQUIRED", root, runnerOnlyTest);
  });

  test("keeps allowed scripts and listed lifecycle commands allowed", () => {
    allows("task-gate -- npm test", root, runnerOnlyTest);

    const withInstall = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: {
        allowedScripts: ["test", "install", "ci"],
        runner: {
          enabled: true,
          commands: [["task-gate"]],
          packageDirs: ["."],
          wrappedScripts: ["test"],
        },
      },
    });
    allows("task-gate -- npm install", root, withInstall);
    allows("task-gate -- npm ci", root, withInstall);
    allows("task-gate -- npm test", root, withInstall);
    denies("task-gate -- npm uninstall", "SHELL_RUNNER_REQUIRED", root, withInstall);
  });
});

describe("generic manager prefix matching", () => {
  const yarnConfig = validateConfig({
    version: 1,
    extends: "npm-basic",
    commands: { allowedManagers: [["yarn"]], forbiddenManagers: [] },
  });

  test("allows an explicitly configured manager", () => {
    allows("yarn test", root, yarnConfig);
    allows("yarn install", root, yarnConfig);
    allows("yarn run test", root, yarnConfig);
  });

  test("rejects an allowed manager outside the package directory", () => {
    denies("yarn test", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", parcelDir, yarnConfig);
  });

  test("matches multi-segment corepack prefixes for non-default managers", () => {
    const corepackYarn = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { allowedManagers: [["corepack", "yarn"]], forbiddenManagers: [] },
    });
    allows("corepack yarn test", root, corepackYarn);
    denies("corepack pnpm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, corepackYarn);
  });

  test("matches prefixes token-exactly including --", () => {
    const yarnDash = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { allowedManagers: [["yarn", "--"]], forbiddenManagers: [] },
    });
    allows("yarn -- test", root, yarnDash);
    denies("yarn test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, yarnDash);
  });

  test("rejects prefix tokens that collapse to -- via managerToken", () => {
    const yarnDash = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { allowedManagers: [["yarn", "--"]], forbiddenManagers: [] },
    });
    denies("yarn --@x test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, yarnDash);
    denies("yarn ./-- test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, yarnDash);
    allows("yarn -- test", root, yarnDash);
    denies("yarn test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, yarnDash);
  });

  test("keeps matching legitimate manager executables and versions", () => {
    allows("yarn@1.22 test", root, yarnConfig);
    allows("./node_modules/.bin/yarn test", root, yarnConfig);
  });

  test("keeps blocking managers that are not allowed", () => {
    denies("yarn test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, npmBasicConfig);
    denies("bun test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, yarnConfig);
    denies("pnpm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", root, yarnConfig);
  });
});

describe("package manager directory options without a subcommand", () => {
  const npmWeb = validateConfig({
    version: 1,
    extends: "npm-basic",
    commands: { packageDir: "parcel" },
  });

  test("checks npm directory options and cwd even without a subcommand", () => {
    denies("npm --prefix src", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmWeb);
    denies("npm --prefix=src", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmWeb);
    denies("npm -C src", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmWeb);
    denies("npm --dir src", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmWeb);
    denies("npm", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, npmWeb);
    allows("npm --prefix parcel", root, npmWeb);
    allows("npm --prefix=parcel", root, npmWeb);
    allows("npm --prefix .", parcelDir, npmWeb);
    allows("npm", parcelDir, npmWeb);
  });

  test("checks pnpm and generic manager directory options without a subcommand", () => {
    const pnpmWeb = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { packageDir: "parcel", allowedManagers: [["pnpm"]], forbiddenManagers: [] },
    });
    denies("pnpm --dir src", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, pnpmWeb);
    allows("pnpm --dir parcel", root, pnpmWeb);

    const yarnWeb = validateConfig({
      version: 1,
      extends: "npm-basic",
      commands: { packageDir: "parcel", allowedManagers: [["yarn"]], forbiddenManagers: [] },
    });
    denies("yarn --cwd src", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, yarnWeb);
    allows("yarn --cwd parcel", root, yarnWeb);
  });
});

describe("shell and commands configuration toggles", () => {
  test("shell.enabled false returns immediately without validating input or paths", () => {
    const config = fixture({
      shell: { enabled: false },
    });
    assert.equal(checkShell({ command: "npm test", workdir: root }, root, config), undefined);
    assert.equal(checkShell({ command: "git stash && eval $(ls)", workdir: root }, root, config), undefined);
    assert.equal(checkShell(null, "relative/root", config), undefined);
    assert.equal(
      checkShell({ command: "ls", workdir: join(base, "missing") }, join(base, "missing-root"), config),
      undefined,
    );
  });

  test("requireAbsoluteWorkdir false resolves relative and missing workdirs against the root", () => {
    const config = validateConfig({
      version: 1,
      extends: "npm-basic",
      shell: { requireAbsoluteWorkdir: false },
    });
    assert.equal(checkShell({ command: "ls", workdir: "parcel" }, root, config), undefined);
    assert.equal(checkShell({ command: "ls" }, root, config), undefined);
    assert.equal(checkShell({ command: "ls", workdir: "." }, root, config), undefined);
    assert.equal(checkShell({ command: "npm test", workdir: "." }, root, config), undefined);
    denies("npm test", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", "parcel", config);
    denies("ls", "SHELL_WORKDIR_INVALID", "missing", config);
    assert.throws(() => checkShell({ command: "ls", workdir: 42 }, root, config), {
      message: /^SHELL_INPUT_INVALID: /,
    });
  });

  test("confineToRoot false allows existing outside workdirs but keeps shell rules", () => {
    const config = validateConfig({
      version: 1,
      extends: "npm-basic",
      shell: { confineToRoot: false },
    });
    allows("ls", outsideDir, config);
    allows("ls", siblingDir, config);
    allows("cd .. && ls", root, config);
    allows("env -C .. ls", root, config);
    allows("cd /tmp && ls", root, config);
    denies("npm test", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", outsideDir, config);
    denies("cd missing && ls", "SHELL_WORKDIR_INVALID", root, config);
    denies("ls", "SHELL_WORKDIR_INVALID", join(root, "missing"), config);
    denies("ls", "SHELL_WORKDIR_INVALID", join(parcelDir, "package.json"), config);
  });

  test("confineToRoot limits directory changes but not file arguments or redirects", () => {
    allows("cat /etc/hostname");
    allows("wc -l /etc/hostname");
    allows(`echo hello > ${join(base, "out.txt")}`);
    denies("cd .. && cat /etc/hostname", "SHELL_WORKDIR_OUTSIDE_ROOT");
  });

  test("forbid toggles each dangerous construct independently", () => {
    const forbidConfig = (forbid) =>
      validateConfig({ version: 1, extends: "npm-basic", shell: { forbid } });

    const onlySubstitution = forbidConfig(["substitution"]);
    denies("echo $(ls)", "SHELL_COMMAND_SUBSTITUTION_FORBIDDEN", root, onlySubstitution);
    allows("eval 'ls'", root, onlySubstitution);
    allows("git stash", root, onlySubstitution);
    allows("(ls)", root, onlySubstitution);

    const onlyEval = forbidConfig(["eval"]);
    denies("eval 'ls'", "SHELL_EVAL_FORBIDDEN", root, onlyEval);
    allows("echo $(ls)", root, onlyEval);
    allows("echo `ls`", root, onlyEval);
    allows("git stash", root, onlyEval);
    allows("(ls)", root, onlyEval);

    const onlyStash = forbidConfig(["git-stash"]);
    denies("git stash", "SHELL_GIT_STASH_FORBIDDEN", root, onlyStash);
    allows("eval 'ls'", root, onlyStash);
    allows("echo $(ls)", root, onlyStash);
    allows("(ls)", root, onlyStash);

    const onlyCompound = forbidConfig(["compound"]);
    denies("(ls)", "SHELL_COMPOUND_SYNTAX_FORBIDDEN", root, onlyCompound);
    denies("if true; then ls; fi", "SHELL_COMPOUND_SYNTAX_FORBIDDEN", root, onlyCompound);
    allows("eval 'ls'", root, onlyCompound);
    allows("echo $(ls)", root, onlyCompound);
    allows("git stash", root, onlyCompound);

    const none = forbidConfig([]);
    allows("eval 'ls'", root, none);
    allows("echo $(ls)", root, none);
    allows("echo `ls`", root, none);
    allows("git stash", root, none);
    allows("(ls)", root, none);
    allows("if true; then ls; fi", root, none);
  });

  test("forbid git-stash still checks commands inside allowed substitutions", () => {
    const config = validateConfig({
      version: 1,
      extends: "npm-basic",
      shell: { forbid: ["git-stash"] },
    });
    denies("echo $(git stash)", "SHELL_GIT_STASH_FORBIDDEN", root, config);
  });

  test("commands.enabled false disables package manager and runner rules but keeps shell basics", () => {
    const config = fixture({
      commands: { enabled: false },
    });
    for (const command of [
      "npm test",
      "npx vitest run",
      "pnpm test",
      "orbit pkg verify",
      "vitest run",
      "node --test tools/x.test.mjs",
      "pytest",
      "python -m unittest discover -s backend",
      "gradle test",
      "mvn test",
      "node machinery/task-gate.mjs -- node --test tools/x.test.mjs",
    ]) {
      allows(command, root, config);
    }
    allows("orbit pkg verify", parcelDir, config);
    denies("git stash", "SHELL_GIT_STASH_FORBIDDEN", root, config);
    denies("echo $(ls)", "SHELL_COMMAND_SUBSTITUTION_FORBIDDEN", root, config);
    denies("eval 'ls'", "SHELL_EVAL_FORBIDDEN", root, config);
    denies("(ls)", "SHELL_COMPOUND_SYNTAX_FORBIDDEN", root, config);
    denies("sh -c 'git stash'", "SHELL_GIT_STASH_FORBIDDEN", root, config);
    denies("ls", "SHELL_WORKDIR_OUTSIDE_ROOT", outsideDir, config);
  });

  test("runner null or disabled removes runner requirements but keeps package manager rules", () => {
    const runnerNull = fixture({
      commands: { runner: null },
    });
    const runnerDisabled = fixture({
      commands: { runner: { enabled: false } },
    });
    for (const config of [runnerNull, runnerDisabled]) {
      for (const command of [
        "vitest run",
        "tsc --noEmit",
        "playwright test",
        "node --test tools/x.test.mjs",
        "python -m unittest discover -s backend",
        "pytest",
        "gradle test",
        "mvn test",
        "vite build",
        "node node_modules/vitest/vitest.mjs run",
      ]) {
        allows(command, parcelDir, config);
      }
      allows("orbit pkg verify", parcelDir, config);
      denies("orbit pkg unknown-script", "SHELL_RUNNER_REQUIRED", parcelDir, config);
      denies("orbit pkg verify", "SHELL_PACKAGE_MANAGER_WORKDIR_INVALID", root, config);
      denies("npm test", "SHELL_PACKAGE_MANAGER_FORBIDDEN", parcelDir, config);
    }
  });
});
