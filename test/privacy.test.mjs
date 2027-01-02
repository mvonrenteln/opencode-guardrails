import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateConfig } from "../src/config.mjs";
import { checkPrivacy as checkPrivacyWithConfig, PRIVACY_RULES } from "../src/rules/privacy.mjs";

function mergePrivacy(base, override) {
  if (override === null || typeof override !== "object" || Array.isArray(override)) {
    return override;
  }
  const result = { ...base };
  for (const [key, value] of Object.entries(override)) {
    const current = base?.[key];
    result[key] =
      current && typeof current === "object" && !Array.isArray(current) &&
      value && typeof value === "object" && !Array.isArray(value)
        ? mergePrivacy(current, value)
        : value;
  }
  return result;
}

const DEFAULT_PRIVACY = {
  blockedPathComponents: ["private-data", "logs"],
  blockedFilePatterns: ["records.db*", "cache.db*"],
};

function makeConfig(overrides = {}) {
  return validateConfig({
    version: 1,
    privacy: mergePrivacy(DEFAULT_PRIVACY, overrides),
  });
}

const guardConfig = makeConfig();

function checkPrivacy(tool, input, rootArg, configArg = guardConfig) {
  return checkPrivacyWithConfig(tool, input, rootArg, configArg);
}

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "privacy-guard-"));
  mkdirSync(join(root, "src"), { recursive: true });
  mkdirSync(join(root, "private-data", "sample-item"), { recursive: true });
  mkdirSync(join(root, "private-data", "sub"), { recursive: true });
  mkdirSync(join(root, "logs"), { recursive: true });
  mkdirSync(join(root, "private-data-atlas"), { recursive: true });
  mkdirSync(join(root, "private"), { recursive: true });
  mkdirSync(join(root, "keys"), { recursive: true });
  writeFileSync(join(root, "src", "private-data.jsx"), "export const private-data = [];\n");
  writeFileSync(join(root, "private-data", "sample-item", "synthetic.mp4"), "x");
  writeFileSync(join(root, "logs", "app.log"), "x");
  writeFileSync(join(root, "records.db"), "x");
  writeFileSync(join(root, "cache.db"), "x");
  writeFileSync(join(root, ".env"), "x");
  writeFileSync(join(root, ".env.local"), "x");
  writeFileSync(join(root, "keys", "cert.pem"), "x");
  writeFileSync(join(root, "private", "note.txt"), "x");
  writeFileSync(join(root, "api.key"), "x");
  symlinkSync(join(root, "private-data"), join(root, "alias-private-data"));
  symlinkSync(join(root, "logs"), join(root, "alias-logs"));
  symlinkSync(join(root, "src"), join(root, "alias-src"));
  symlinkSync(join(root, "records.db"), join(root, "alias-db"));
  symlinkSync(join(root, ".env"), join(root, "alias-env"));
  symlinkSync(join(root, "api.key"), join(root, "alias-key"));
  symlinkSync(join(root, "private"), join(root, "alias-private"));
  symlinkSync("../private-data", join(root, "src", "alias"));
  symlinkSync("../private-data/sub", join(root, "src", "link"));
  symlinkSync("private-data", join(root, "cx"));
  symlinkSync(join(root, "private-data"), join(root, "sensitive dir"));
  symlinkSync(join(root, "records.db"), join(root, "my db"));
  return root;
}

function rejects(tool, input, rootArg, expected = null, configArg = guardConfig) {
  assert.throws(
    () => checkPrivacy(tool, input, rootArg, configArg),
    (error) => {
      assert.ok(error instanceof Error);
      assert.match(error.message, /^[A-Z][A-Z0-9_]+(?:: |$)/);
      if (expected) {
        assert.ok(
          error.message === expected || error.message.startsWith(`${expected}: `),
          `expected rule prefix ${expected}, got: ${error.message}`,
        );
      }
      assert.ok(!error.message.includes(String(rootArg)));
      return true;
    },
  );
}

const root = fixture();
test.after(() => rmSync(root, { recursive: true, force: true }));

test("allows safe and matching-name paths", () => {
  assert.equal(checkPrivacy("read", { filePath: join(root, "src", "private-data.jsx") }, root), undefined);
  assert.equal(checkPrivacy("read", { filePath: "src/private-data.jsx" }, root), undefined);
  assert.equal(checkPrivacy("read", { filePath: "private-data-atlas/readme.md" }, root), undefined);
  assert.equal(checkPrivacy("subagent", { prompt: "Review repository private-data-atlas/readme.md" }, root), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "src/**/*.jsx" }, root), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "src/private-data.jsx" }, root), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "./src/**/*.jsx" }, root), undefined);
  assert.equal(checkPrivacy("Read", { file_path: "src/private-data.jsx" }, root), undefined);
  rejects("glob", "**/*", root, PRIVACY_RULES.broadSearch);
  assert.equal(checkPrivacy("grep", { pattern: "private-data", path: "src" }, root), undefined);
  assert.equal(checkPrivacy("grep", { pattern: "logs", path: "src/private-data.jsx" }, root), undefined);
});

test("allows path components containing a blocked component on either side", () => {
  for (const name of ["private-data-atlas", "atlas-private-data"]) {
    const filePath = `${name}/readme.md`;
    assert.equal(checkPrivacy("read", { filePath }, root), undefined);
    assert.equal(checkPrivacy("subagent", { prompt: `Review ${filePath}` }, root), undefined);
    assert.equal(checkPrivacy("shell", { command: `cat ${filePath}` }, root), undefined);
  }
  rejects("read", { filePath: "private-data/readme.md" }, root, PRIVACY_RULES.sensitivePath);
});

test("blocks direct sensitive paths, live databases, Windows and directory targets", () => {
  rejects("read", { filePath: "private-data" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "logs/" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: join(root, "private-data", "sample-item", "synthetic.mp4") }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "C:\\work\\private-data\\any\\video.mp4" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "..\\logs\\app.log" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "records.db" }, root, PRIVACY_RULES.protectedFile);
  rejects("read", { filePath: "data/cache.db" }, root, PRIVACY_RULES.protectedFile);
  rejects("read", { filePath: "records.db-wal" }, root, PRIVACY_RULES.protectedFile);
  rejects("glob", { pattern: "private-data/**" }, root, PRIVACY_RULES.sensitivePath);
  rejects("glob", { pattern: "**/logs/*" }, root, PRIVACY_RULES.sensitivePath);
});

test("blocks symlink aliases to sensitive directories and databases", () => {
  rejects("read", { filePath: "alias-private-data/sample-item/synthetic.mp4" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "alias-logs/app.log" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "alias-db" }, root, PRIVACY_RULES.protectedFile);
  rejects("glob", { pattern: "alias-private-data/**" }, root, PRIVACY_RULES.sensitivePath);
  rejects("grep", { pattern: "x", path: "alias-logs" }, root, PRIVACY_RULES.sensitivePath);
  assert.equal(checkPrivacy("read", { filePath: "alias-src/private-data.jsx" }, root), undefined);
  rejects("shell", { command: "cat alias-private-data/sample-item/synthetic.mp4" }, root, PRIVACY_RULES.sensitivePath);
});

test("resolves symlinks before applying parent traversal for every path tool", () => {
  rejects("shell", { command: "cat src/link/../private.txt" }, root, PRIVACY_RULES.sensitivePath);
  rejects("read", { filePath: "src/link/../private.txt" }, root, PRIVACY_RULES.sensitivePath);
  rejects("grep", { pattern: "x", path: "src/link/../private.txt" }, root, PRIVACY_RULES.sensitivePath);
  rejects("glob", { pattern: "src/link/../private.txt" }, root, PRIVACY_RULES.sensitivePath);
  rejects(
    "patch",
    { patchText: "*** Begin Patch\n*** Update File: src/link/../private.txt\n@@\n-a\n+b\n*** End Patch" },
    root,
    PRIVACY_RULES.sensitivePath,
  );
});

test("checks shell path tokens against the effective segment cwd", () => {
  rejects("shell", { command: "cd src && cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd src; cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd src && bash -c 'cat alias/private.txt'", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "bash -c 'cd src && cat alias/private.txt'", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd src && cat > alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd src && > alias/private.txt cat", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd src && > alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "> alias/private.txt", workdir: "src" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "> cx/f", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: `cd ${root} && > cx/f`, workdir: "src" }, root, PRIVACY_RULES.sensitivePath);
  assert.equal(checkPrivacy("shell", { command: "cd src && cat private-data.jsx", workdir: root }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "cd src && > private-data.jsx", workdir: root }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: `cd ${root} && > alias/private.txt`, workdir: "src" }, root), undefined);
});

test("blocks broad root searches that could reach sensitive directories", () => {
  rejects("grep", { pattern: "x" }, root, PRIVACY_RULES.broadSearch);
  rejects("grep", { pattern: "x", path: "." }, root, PRIVACY_RULES.broadSearch);
  rejects("grep", { pattern: "x", path: root }, root, PRIVACY_RULES.broadSearch);
  rejects("glob", { pattern: "**/*" }, root, PRIVACY_RULES.broadSearch);
  rejects("glob", { pattern: "*" }, root, PRIVACY_RULES.broadSearch);
  rejects("glob", { pattern: "**/*.db" }, root, PRIVACY_RULES.broadSearch);
  rejects("glob", { pattern: "*.db" }, root, PRIVACY_RULES.broadSearch);
  rejects("glob", { pattern: "**/records.db" }, root, PRIVACY_RULES.broadSearch);
});

test("patch checks only target paths, not context lines", () => {
  const bodyOnly = [
    "*** Begin Patch",
    "*** Update File: src/private-data.jsx",
    "@@",
    '-const old = "private-data/sample-item/synthetic.mp4";',
    '+const next = "logs/app.log records.db";',
    "*** End Patch",
  ].join("\n");
  assert.equal(checkPrivacy("patch", { patchText: bodyOnly }, root), undefined);
  assert.equal(checkPrivacy("patch", bodyOnly, root), undefined);

  const unifiedBodyOnly = [
    "diff --git a/src/private-data.jsx b/src/private-data.jsx",
    "--- a/src/private-data.jsx",
    "+++ b/src/private-data.jsx",
    "@@ -1 +1 @@",
    '-const x = "private-data/sample-item/video.mp4";',
    '+const x = "cache.db";',
  ].join("\n");
  assert.equal(checkPrivacy("patch", { patchText: unifiedBodyOnly }, root), undefined);

  rejects(
    "patch",
    { patchText: "*** Begin Patch\n*** Update File: private-data/sample-item/synthetic.mp4\n@@\n-a\n+b\n*** End Patch" },
    root,
    PRIVACY_RULES.sensitivePath,
  );
  rejects(
    "patch",
    { patchText: "*** Begin Patch\n*** Add File: logs/app.log\n+hello\n*** End Patch" },
    root,
    PRIVACY_RULES.sensitivePath,
  );
  rejects(
    "patch",
    { patchText: "*** Begin Patch\n*** Update File: src/private-data.jsx\n*** Move to: logs/app.log\n*** End Patch" },
    root,
    PRIVACY_RULES.sensitivePath,
  );
  rejects(
    "patch",
    { Patch_Text: "*** Begin Patch\n*** Update File: private-data/sample-item/synthetic.mp4\n*** End Patch" },
    root,
    PRIVACY_RULES.sensitivePath,
  );
  rejects(
    "patch",
    { patchText: "--- a/src/private-data.jsx\n+++ b/records.db\n@@\n-a\n+b\n" },
    root,
    PRIVACY_RULES.protectedFile,
  );
  rejects(
    "patch",
    { patchText: "diff --git a/src/private-data.jsx b/logs/app.log\n--- a/src/private-data.jsx\n+++ b/logs/app.log\n" },
    root,
    PRIVACY_RULES.sensitivePath,
  );
});

test("shell blocks direct paths, symlink aliases, live databases and broad searches", () => {
  rejects("shell", { command: "cat private-data/sample-item/synthetic.mp4" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "ls -la logs/" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cat --file=private-data/sample-item/synthetic.mp4" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cat records.db" }, root, PRIVACY_RULES.protectedFile);
  rejects("shell", { command: "cat cache.db-wal" }, root, PRIVACY_RULES.protectedFile);
  rejects("shell", { command: "cat alias-logs/app.log" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "ls", workdir: "private-data" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "grep -r x ." }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "grep -rn x" }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "rg x" }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "find . -name '*.js'" }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "grep -r x .." }, root, PRIVACY_RULES.broadSearch);
  assert.equal(checkPrivacy("shell", { command: "node --test specimens/privacy.test.mjs" }, root), undefined);
  assert.equal(checkPrivacy("shell", "node --test specimens/privacy.test.mjs", root), undefined);
  assert.equal(checkPrivacy("shell", { command: "git status --short" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat src/private-data.jsx" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "git diff -- private-data-atlas" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "grep -r x src" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "find src -name '*.jsx'" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "tree src" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "grep -r x .", workdir: "src" }, root), undefined);
  rejects("shell", { command: "python3 -c \"print(list(pathlib.Path('logs').iterdir()))\"" }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "tree" }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "bash -c 'grep -r x .'" }, root, PRIVACY_RULES.broadSearch);
});

test("quoted Git pathspecs are not shell database globs", () => {
  for (const command of [
    "git diff -- 'docs/**'",
    'git -C . status --short -- "src/*"',
    "git --no-pager log HEAD -- 'docs/**' 'src/**'",
    "git ls-files -- 'src/**'",
    // Every Git subcommand accepts quoted pathspecs after "--"; they are Git
    // patterns, not shell globs (review F-01: unquoted ones stay blocked).
    "git add -- 'docs/**'",
  ]) assert.equal(checkPrivacy("shell", { command }, root), undefined);
});

test("Git pathspec magic cannot hide sensitive paths or database aliases", () => {
  for (const command of [
    "git status -- ':(top)logs/**'",
    "git diff -- ':(glob)private-data/**'",
    "git log -- ':(top,glob,icase)LOGS/**'",
    "git show -- ':(exclude,top)alias-logs/**'",
    "git diff -- ':!private-data/**'",
    "git status -- ':^logs/**'",
    "git ls-files -- ':/!:alias-private-data/**'",
    "git diff -- ':!logs/'*",
  ]) rejects("shell", command, root, PRIVACY_RULES.sensitivePath);
  for (const path of [":(literal)records.db", ":(top,icase)CACHE.DB-wal", ":/alias-db", ":!cache.db"]) {
    rejects("shell", `git diff -- '${path}'`, root, PRIVACY_RULES.protectedFile);
  }
  for (const path of [":(top,glob)docs/**", ":(icase)src/private-data.jsx", ":!docs/**", ":/^:src/**"]) {
    assert.equal(checkPrivacy("shell", `git status -- '${path}'`, root), undefined);
  }
});

test("Git pathspec handling preserves path, shell glob and redirect checks", () => {
  for (const path of ["private-data/**", "logs/**", "alias-logs/**"]) {
    rejects("shell", `git diff -- '${path}'`, root, PRIVACY_RULES.sensitivePath);
  }
  for (const command of [
    "git log -- records.db",
    "git status -- *.db",
    "git diff --no-index -- 'docs/**' src",
    "git diff -- 'docs/**' > 'docs/**'",
    "git diff -- 'docs/**' < *.db",
    "git diff -- 'docs/**' && cat *.db",
    "git diff -- 'docs/**' | cat 'docs/**'",
  ]) rejects("shell", command, root, PRIVACY_RULES.protectedFile);
});

test("webfetch and direct curl/wget allow external docs and block local targets on any port", () => {
  rejects("webfetch", { url: "http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://LOCALHOST./x" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://127.0.0.1:9999/health" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://127.8.9.10/" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://0.0.0.0:3000/" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://[::1]:5173/" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://2130706433:8000/" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://10.1.2.3/" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://192.168.1.20/" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://app.localhost/" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("webfetch", { url: "https://example.com/docs" }, root), undefined);
  assert.equal(checkPrivacy("webfetch", { url: "https://docs.python.org/3/library/urllib.html" }, root), undefined);

  rejects("shell", { command: "curl http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "curl -s http://127.0.0.1:1234/health" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget http://[::1]:8080/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "curl -sS localhost:9999/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "env curl http://0.0.0.0:4321/" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "bash -c 'curl http://127.0.0.1:7777/'" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "curl https://example.com/docs" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget https://example.org/archive.tar.gz" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl https://example.com/private-data/docs" }, root), undefined);
});

test("subagent enforces prompt privacy without model binding logic", () => {
  const neutralPrompt = "Inspect the synthetic fixture in the temporary workspace and report technical status only.";
  assert.equal(checkPrivacy("subagent", { agent: "sample-agent", model: "fictional-lab/imaginary-model", prompt: neutralPrompt }, root), undefined);
  assert.equal(checkPrivacy("subagent", { agent: "diagnostic-agent", prompt: neutralPrompt }, root), undefined);
  assert.equal(checkPrivacy("subagent", { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: neutralPrompt }, root), undefined);

  const safeRules =
    "Rules only: never touch `private-data/` or `logs/` or records.db or cache.db; repository name example-project and file src/private-data.jsx are fine; use private-data/{item}/video.mp4 placeholders or an arbitrary item/media fixture.";
  assert.equal(checkPrivacy("subagent", { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: safeRules }, root), undefined);

  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "Please inspect private-data/sample-item/synthetic.mp4" },
    root,
    PRIVACY_RULES.promptLeak,
  );
  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "Read logs/app.log and summarize" },
    root,
    PRIVACY_RULES.promptLeak,
  );
  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "Media id 7312345678901234567 has issues" },
    root,
    PRIVACY_RULES.promptLeak,
  );
  assert.throws(
    () => checkPrivacy("subagent", { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "password=synthetic-secret-value" }, root),
    (error) => {
      assert.ok(error.message.startsWith(`${PRIVACY_RULES.promptLeak}: `));
      assert.ok(!error.message.includes("synthetic-secret-value"));
      return true;
    },
  );
  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "password=synthetic-secret-value" },
    root,
    PRIVACY_RULES.promptLeak,
  );
  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "Authorization: Bearer synthetic.token.value" },
    root,
    PRIVACY_RULES.promptLeak,
  );
  rejects(
    "subagent",
    {
      agent: "reviewer",
      model: "fictional-lab/imaginary-model",
      prompt: "2026-12-26 10:11:12,345 ERROR service.api: synthetic failure line",
    },
    root,
    PRIVACY_RULES.promptLeak,
  );
  rejects(
    "subagent",
    {
      agent: "reviewer",
      model: "fictional-lab/imaginary-model",
      prompt: '127.0.0.1 - - "GET /api/status HTTP/1.1" 200 17',
    },
    root,
    PRIVACY_RULES.promptLeak,
  );
});

test("blocks traversal globs, broad root listings, and wildcard db reads", () => {
  rejects("glob", { pattern: "src/../**/*" }, root, PRIVACY_RULES.broadSearch);
  rejects("glob", { pattern: "src/../*.jsx" }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "ls */" }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "du -h ." }, root, PRIVACY_RULES.broadSearch);
  rejects("shell", { command: "cat *.db" }, root, PRIVACY_RULES.protectedFile);
  assert.equal(checkPrivacy("shell", { command: "du -h src" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "ls src/*.jsx" }, root), undefined);
});

test("blocks local HTTP variants including curl.exe, redirection, and spaces in URLs", () => {
  rejects("shell", { command: "curl.exe http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "curl >out http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://localhost:8000/api/synthetic path" }, root, PRIVACY_RULES.localHttp);
  rejects("webfetch", { url: "http://127.0.0.1:8000/api/synthetic path" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("webfetch", { url: "https://example.org/api/synthetic path" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl >out https://example.org" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl https://example.org 2>err" }, root), undefined);
});

test("blocks sensitive paths attached to labels in briefings", () => {
  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "Pfad=private-data/synthetic/file" },
    root,
    PRIVACY_RULES.promptLeak,
  );
  rejects(
    "subagent",
    { agent: "reviewer", model: "fictional-lab/imaginary-model", prompt: "Briefing: Pfad=private-data/synthetic/file" },
    root,
    PRIVACY_RULES.promptLeak,
  );
});

test("allows pure privacy rules in briefings", () => {
  const neutral = { agent: "reviewer", model: "fictional-lab/imaginary-model" };
  assert.equal(checkPrivacy("subagent", { ...neutral, prompt: "SessionID: ses_synthetic" }, root), undefined);
  assert.equal(checkPrivacy("subagent", { ...neutral, prompt: "Keine private-data/logs/ anfassen" }, root), undefined);
  assert.equal(checkPrivacy("subagent", { ...neutral, prompt: "Keine data/records.db lesen" }, root), undefined);
  assert.equal(
    checkPrivacy(
      "subagent",
      { ...neutral, prompt: "SessionID: ses_synthetic; Keine private-data/logs/ anfassen; Keine data/records.db lesen" },
      root,
    ),
    undefined,
  );
});

test("allows search patterns, pipelines, and safe curl options", () => {
  assert.equal(checkPrivacy("shell", { command: "rg private-data src" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "git diff | grep foo" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl -m 5 https://example.org" }, root), undefined);
});

test("glob with invalid syntax reports a neutral rule id", () => {
  assert.throws(
    () => checkPrivacy("glob", { pattern: "[" }, root),
    (error) => {
      assert.ok(error.message.startsWith(`${PRIVACY_RULES.broadSearch}: `));
      assert.match(error.message, /^[A-Z][A-Z0-9_]+(?:: |$)/);
      assert.ok(!/regular expression|unterminated|invalid regexp/i.test(error.message));
      return true;
    },
  );
});

test("privacy.enabled false disables every privacy check", () => {
  const off = makeConfig({ enabled: false });
  assert.equal(
    checkPrivacy("read", { filePath: "private-data/sample-item/synthetic.mp4" }, root, off),
    undefined,
  );
  assert.equal(
    checkPrivacy("shell", { command: "cat records.db; curl http://localhost:8000/api" }, root, off),
    undefined,
  );
  assert.equal(checkPrivacy("webfetch", { url: "http://localhost:8000/api" }, root, off), undefined);
  assert.equal(
    checkPrivacy(
      "subagent",
      { agent: "reviewer", prompt: "Please inspect private-data/synthetic/file password=synthetic-secret-value" },
      root,
      off,
    ),
    undefined,
  );
});

test("empty configured path and file lists disable path protection", () => {
  const empty = makeConfig({ blockedPathComponents: [], blockedFilePatterns: [] });
  assert.equal(
    checkPrivacy("read", { filePath: "private-data/sample-item/synthetic.mp4" }, root, empty),
    undefined,
  );
  assert.equal(checkPrivacy("read", { filePath: "records.db" }, root, empty), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat records.db && cat logs/app.log" }, root, empty), undefined);
  assert.equal(checkPrivacy("grep", { pattern: "x", path: "private-data" }, root, empty), undefined);
  assert.equal(checkPrivacy("subagent", { prompt: "Please inspect private-data/synthetic/file" }, root, empty), undefined);
  rejects("grep", { pattern: "x" }, root, PRIVACY_RULES.broadSearch, empty);
  rejects("webfetch", { url: "http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp, empty);
});

test("configured path components and file patterns replace hardcoded defaults", () => {
  const custom = makeConfig({
    blockedPathComponents: ["Private"],
    blockedFilePatterns: ["*.key", "secret-*.txt"],
  });
  rejects("read", { filePath: "private/note.txt" }, root, PRIVACY_RULES.sensitivePath, custom);
  rejects("read", { filePath: "PRIVATE/note.txt" }, root, PRIVACY_RULES.sensitivePath, custom);
  rejects("read", { filePath: "alias-private/note.txt" }, root, PRIVACY_RULES.sensitivePath, custom);
  rejects("shell", { command: "cd private && cat note.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath, custom);
  rejects("shell", { command: "ls", workdir: "private" }, root, PRIVACY_RULES.sensitivePath, custom);
  rejects("webfetch", { url: "file:///tmp/private/note.txt" }, root, PRIVACY_RULES.sensitivePath, custom);
  rejects("read", { filePath: "api.key" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("read", { filePath: "keys/API.KEY" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("read", { filePath: "alias-key" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("read", { filePath: "secret-notes.txt" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "cat api.key" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "cat --file=secret-notes.txt" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "cat *.key" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "bat api.key" }, root, PRIVACY_RULES.protectedFile, custom);
  assert.equal(checkPrivacy("read", { filePath: "private-data/sample-item/synthetic.mp4" }, root, custom), undefined);
  assert.equal(checkPrivacy("read", { filePath: "records.db" }, root, custom), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat logs/app.log" }, root, custom), undefined);
  assert.equal(checkPrivacy("read", { filePath: "private-data-atlas/readme.md" }, root, custom), undefined);
});

test("broadSearchFromRoot false skips broad search checks but keeps direct protection", () => {
  const noBroad = makeConfig({ broadSearchFromRoot: false });
  assert.equal(checkPrivacy("grep", { pattern: "x" }, root, noBroad), undefined);
  assert.equal(checkPrivacy("grep", { pattern: "x", path: "." }, root, noBroad), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "**/*" }, root, noBroad), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "*" }, root, noBroad), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "**/*.db" }, root, noBroad), undefined);
  assert.equal(checkPrivacy("glob", { pattern: "src/../**/*" }, root, noBroad), undefined);
  assert.equal(checkPrivacy("shell", { command: "ls */" }, root, noBroad), undefined);
  assert.equal(checkPrivacy("shell", { command: "du -h ." }, root, noBroad), undefined);
  assert.equal(checkPrivacy("shell", { command: "grep -r x ." }, root, noBroad), undefined);
  assert.equal(checkPrivacy("shell", { command: "find . -name '*.js'" }, root, noBroad), undefined);
  rejects("grep", { pattern: "x", path: "private-data" }, root, PRIVACY_RULES.sensitivePath, noBroad);
  rejects("read", { filePath: "logs/app.log" }, root, PRIVACY_RULES.sensitivePath, noBroad);
  rejects("glob", { pattern: "private-data/**" }, root, PRIVACY_RULES.sensitivePath, noBroad);
  rejects("glob", { pattern: "logs/**" }, root, PRIVACY_RULES.sensitivePath, noBroad);
  rejects("glob", { pattern: "**/records.db" }, root, PRIVACY_RULES.protectedFile, noBroad);
  rejects("shell", { command: "cat records.db" }, root, PRIVACY_RULES.protectedFile, noBroad);
  rejects(
    "shell",
    { command: "cat private-data/sample-item/synthetic.mp4" },
    root,
    PRIVACY_RULES.sensitivePath,
    noBroad,
  );
  rejects("shell", { command: "ls", workdir: "private-data" }, root, PRIVACY_RULES.sensitivePath, noBroad);
  rejects("shell", { command: "grep -r x private-data" }, root, PRIVACY_RULES.sensitivePath, noBroad);
});

test("localHttp allowedOrigins allow only exact origins and block other local targets", () => {
  const allowed = makeConfig({
    localHttp: { allowedOrigins: ["http://localhost:8000", "https://127.0.0.1:8443"] },
  });
  assert.equal(checkPrivacy("webfetch", { url: "http://localhost:8000/api" }, root, allowed), undefined);
  assert.equal(checkPrivacy("webfetch", { url: "HTTP://LOCALHOST:8000/api?x=1" }, root, allowed), undefined);
  assert.equal(checkPrivacy("webfetch", { url: "https://127.0.0.1:8443/health" }, root, allowed), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl http://localhost:8000/api" }, root, allowed), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl localhost:8000/api" }, root, allowed), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl --url=http://localhost:8000/api" }, root, allowed), undefined);
  assert.equal(checkPrivacy("shell", { command: "bash -c 'curl http://localhost:8000/api'" }, root, allowed), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl >out http://localhost:8000/api" }, root, allowed), undefined);
  rejects("webfetch", { url: "http://localhost:8001/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("webfetch", { url: "http://127.0.0.1:8000/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("webfetch", { url: "https://localhost:8000/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("webfetch", { url: "http://127.0.0.1:8443/health" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("shell", { command: "curl http://localhost:8001/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("shell", { command: "curl --url=http://localhost:8001/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("shell", { command: "env curl http://127.0.0.1:8000/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("shell", { command: "bash -c 'curl http://localhost:8001/api'" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("shell", { command: "wget https://localhost:8000/api" }, root, PRIVACY_RULES.localHttp, allowed);
  rejects("webfetch", { url: "http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp, guardConfig);
});

test("localHttp disabled skips local HTTP checks but keeps file URL path protection", () => {
  const off = makeConfig({ localHttp: { enabled: false } });
  assert.equal(checkPrivacy("webfetch", { url: "http://localhost:8000/api" }, root, off), undefined);
  assert.equal(
    checkPrivacy("shell", { command: "curl http://127.0.0.1:8000/api && wget http://localhost:9999/x" }, root, off),
    undefined,
  );
  rejects(
    "webfetch",
    { url: `file://${join(root, "private-data", "sample-item", "synthetic.mp4")}` },
    root,
    PRIVACY_RULES.sensitivePath,
    off,
  );
});

test("protectedFiles block read, patch and shell accesses with PRIVACY_PROTECTED_FILE", () => {
  const secrets = makeConfig({ secrets: { protectedFiles: [".env", ".env.*", "*.pem"] } });
  for (const filePath of [".env", ".env.local", "keys/cert.pem", "KEYS/CERT.PEM", "alias-env"]) {
    rejects("read", { filePath }, root, PRIVACY_RULES.protectedFile, secrets);
  }
  rejects(
    "patch",
    { patchText: "*** Begin Patch\n*** Update File: .env\n@@\n-a\n+b\n*** End Patch" },
    root,
    PRIVACY_RULES.protectedFile,
    secrets,
  );
  rejects(
    "patch",
    { patchText: "--- a/src/private-data.jsx\n+++ b/.env\n@@\n-a\n+b\n" },
    root,
    PRIVACY_RULES.protectedFile,
    secrets,
  );
  rejects("patch", { filePath: "keys/cert.pem" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat .env" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat .env.local" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat --file=.env" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat keys/cert.pem" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat *.pem" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "echo x > .env" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat alias-env" }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("grep", { pattern: "x", path: ".env" }, root, PRIVACY_RULES.protectedFile, secrets);
  assert.equal(checkPrivacy("read", { filePath: "src/private-data.jsx" }, root, secrets), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat src/private-data.jsx" }, root, secrets), undefined);
  assert.equal(checkPrivacy("read", { filePath: ".env" }, root, guardConfig), undefined);
});

test("secrets toggles file protection and prompt token patterns independently", () => {
  const secretsOff = makeConfig({
    secrets: { enabled: false, protectedFiles: [".env", "*.pem"], tokenPatterns: true },
  });
  assert.equal(checkPrivacy("read", { filePath: ".env" }, root, secretsOff), undefined);
  assert.equal(checkPrivacy("read", { filePath: "keys/cert.pem" }, root, secretsOff), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat .env" }, root, secretsOff), undefined);
  rejects("read", { filePath: "records.db" }, root, PRIVACY_RULES.protectedFile, secretsOff);
  assert.equal(
    checkPrivacy("subagent", { agent: "reviewer", prompt: "password=synthetic-secret-value" }, root, secretsOff),
    undefined,
  );
  rejects(
    "subagent",
    { agent: "reviewer", prompt: "Please inspect private-data/synthetic/file" },
    root,
    PRIVACY_RULES.promptLeak,
    secretsOff,
  );

  const noTokens = makeConfig({ secrets: { protectedFiles: [".env", "*.pem"], tokenPatterns: false } });
  rejects("read", { filePath: ".env" }, root, PRIVACY_RULES.protectedFile, noTokens);
  rejects("shell", { command: "cat keys/cert.pem" }, root, PRIVACY_RULES.protectedFile, noTokens);
  assert.equal(checkPrivacy("subagent", { prompt: "password=synthetic-secret-value" }, root, noTokens), undefined);
  assert.equal(checkPrivacy("subagent", { prompt: "-----BEGIN PRIVATE KEY-----" }, root, noTokens), undefined);
  assert.equal(
    checkPrivacy("subagent", { prompt: "Authorization: Bearer synthetic.token.value" }, root, noTokens),
    undefined,
  );
  rejects(
    "subagent",
    { prompt: "Media id 7312345678901234567 has issues" },
    root,
    PRIVACY_RULES.promptLeak,
    noTokens,
  );
  rejects(
    "subagent",
    { prompt: "2026-12-26 10:11:12,345 ERROR service.api: synthetic failure line" },
    root,
    PRIVACY_RULES.promptLeak,
    noTokens,
  );
});

test("promptLeak disabled skips the entire prompt leak check", () => {
  const noPrompt = makeConfig({ promptLeak: { enabled: false } });
  for (const prompt of [
    "Please inspect private-data/synthetic/file",
    "password=synthetic-secret-value",
    "Media id 7312345678901234567 has issues",
    "2026-12-26 10:11:12,345 ERROR service.api: synthetic failure line",
    '127.0.0.1 - - "GET /api/status HTTP/1.1" 200 17',
  ]) {
    assert.equal(checkPrivacy("subagent", { agent: "reviewer", prompt }, root, noPrompt), undefined);
  }
  rejects(
    "read",
    { filePath: "private-data/sample-item/synthetic.mp4" },
    root,
    PRIVACY_RULES.sensitivePath,
    noPrompt,
  );
});

test("promptLeak uses configured path and file lists", () => {
  const custom = makeConfig({
    blockedPathComponents: ["private"],
    blockedFilePatterns: ["*.sqlite"],
  });
  rejects("subagent", { prompt: "Please inspect private/note.txt" }, root, PRIVACY_RULES.promptLeak, custom);
  rejects("subagent", { prompt: "Please inspect data/state.sqlite" }, root, PRIVACY_RULES.promptLeak, custom);
  assert.equal(checkPrivacy("subagent", { prompt: "Please inspect private-data/synthetic/file" }, root, custom), undefined);
  assert.equal(checkPrivacy("subagent", { prompt: "Please inspect data/records.db" }, root, custom), undefined);
});

test("privacy module does not implement model binding checks", () => {
  const neutral = "Inspect the synthetic fixture in the temporary workspace and report technical status only.";
  assert.equal(
    checkPrivacy("subagent", { agent: "sample-agent", model: "provider/other-model", prompt: neutral }, root),
    undefined,
  );
  assert.equal(
    checkPrivacy("subagent", { agent: "diagnostic-agent", model: "example-provider/other-model", prompt: neutral }, root),
    undefined,
  );
  assert.equal("specialModel" in PRIVACY_RULES, false);
  assert.equal("liveDb" in PRIVACY_RULES, false);
  assert.equal(Object.values(PRIVACY_RULES).includes("PRIVACY_MODEL_BINDING"), false);
  assert.equal(Object.values(PRIVACY_RULES).includes("PRIVACY_PROTECTED_FILE"), true);
});

test("curl and wget option parsing blocks local targets through -O, -r and --", () => {
  rejects("shell", { command: "curl -O http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "curl -- http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -r http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -O out.bin http://127.0.0.1:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "curl -o out http://127.0.0.1:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "curl -oout http://127.0.0.1:8000/x" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "curl -O https://example.com/a.bin" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "curl -- https://example.com/docs" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -r https://example.org/" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -O out.bin https://example.org/a" }, root), undefined);
});

test("wget -i and --input-file operands are validated as local HTTP targets", () => {
  rejects("shell", { command: "wget -i http://localhost:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget --input-file http://127.0.0.1:9999/y" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget --input-file=http://[::1]:8080/z" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "wget -i urls.txt https://example.com/file" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget --input-file=urls.txt https://example.org/a" }, root), undefined);
  const allowed = makeConfig({ localHttp: { allowedOrigins: ["http://localhost:8000"] } });
  assert.equal(checkPrivacy("shell", { command: "wget -i http://localhost:8000/x" }, root, allowed), undefined);
  rejects("shell", { command: "wget --input-file=http://127.0.0.1:9999/y" }, root, PRIVACY_RULES.localHttp, allowed);
});

test("wget -i and --input-file bare operands are local files, not HTTP targets", () => {
  // Bare words without a URL scheme are input file names; host-like suffixes
  // such as .local or .internal must not be read as local hosts in any form.
  assert.equal(checkPrivacy("shell", { command: "wget -i urls.local https://example.com/file" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget --input-file=urls.internal https://example.org/a" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget --input-file urls.internal https://example.org/a" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -qi localhost https://example.com/file" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -iurls.local https://example.com/file" }, root), undefined);
  // Explicit URL operands keep the local HTTP policy in every form.
  rejects("shell", { command: "wget -i http://localhost:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget --input-file=http://127.0.0.1:9999/y" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -qihttp://[::1]:8080/z" }, root, PRIVACY_RULES.localHttp);
  const allowed = makeConfig({ localHttp: { allowedOrigins: ["http://localhost:8000"] } });
  assert.equal(checkPrivacy("shell", { command: "wget -i http://localhost:8000/x" }, root, allowed), undefined);
  rejects("shell", { command: "wget --input-file=http://127.0.0.1:9999/y" }, root, PRIVACY_RULES.localHttp, allowed);
});

test("wget -i attached operand is validated including query equals signs", () => {
  rejects("shell", { command: "wget -ihttp://localhost:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -ihttp://127.0.0.1:9999/y?a=b" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "wget -iurls.txt https://example.com/file" }, root), undefined);
  const allowed = makeConfig({ localHttp: { allowedOrigins: ["http://localhost:8000"] } });
  assert.equal(checkPrivacy("shell", { command: "wget -ihttp://localhost:8000/x?a=b" }, root, allowed), undefined);
  rejects("shell", { command: "wget -ihttp://127.0.0.1:9999/y?a=b" }, root, PRIVACY_RULES.localHttp, allowed);
});

test("wget short option groups screen -i after preceding flags and end at value options", () => {
  rejects("shell", { command: "wget -qihttp://localhost:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -qi http://[::1]:8080/z" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "wget -qihttps://example.com/file" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -q urls.txt https://example.org/a" }, root), undefined);
  // The group ends at a real value-taking option: the remainder is its operand, not further options.
  assert.equal(checkPrivacy("shell", { command: "wget -O-ihttp://localhost:8000/x" }, root), undefined);
});

test("wget -H and -x are pure flags per wget --help and do not swallow following input", () => {
  rejects("shell", { command: "wget -H http://localhost:8000/api" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -x http://127.0.0.1:9999/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -Hx http://[::1]:8080/z" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "wget -H https://example.org/" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -x https://example.org/file" }, root), undefined);
  const allowed = makeConfig({ localHttp: { allowedOrigins: ["http://localhost:8000"] } });
  assert.equal(checkPrivacy("shell", { command: "wget -H http://localhost:8000/api" }, root, allowed), undefined);
  rejects("shell", { command: "wget -x http://127.0.0.1:9999/x" }, root, PRIVACY_RULES.localHttp, allowed);
  // --header remains value-taking and consumes its operand.
  rejects("shell", { command: 'wget --header "X-Test: 1" http://localhost:8000/api' }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: 'wget --header "Host: example.com" https://example.org/a' }, root), undefined);
});

test("wget short options with mandatory operands consume exactly one operand", () => {
  // Per LC_ALL=C wget --help (GNU Wget 1.21.4) each of these takes a mandatory
  // argument; the operand is consumed, and a protected URL after it stays a
  // positional target that must be recognized.
  for (const option of ["-a", "-B", "-Q", "-l", "-I", "-X"]) {
    rejects("shell", { command: `wget ${option} value http://localhost:8000/x` }, root, PRIVACY_RULES.localHttp);
  }
});

test("wget -B and --base operands are validated as local HTTP targets", () => {
  // The base URL is the origin for resolving relative links from -i input files,
  // so it must obey the same local HTTP policy.
  rejects("shell", { command: "wget -i urls.txt -B http://localhost:8000/" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget --base http://127.0.0.1:9999/ -i urls.txt https://example.com/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget --base=http://[::1]:8080/" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -qBhttp://localhost:8000/" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "wget -i urls.txt -B https://example.org/base/ https://example.com/x" }, root), undefined);
  const allowed = makeConfig({ localHttp: { allowedOrigins: ["http://localhost:8000"] } });
  assert.equal(checkPrivacy("shell", { command: "wget -i urls.txt -B http://localhost:8000/" }, root, allowed), undefined);
  rejects("shell", { command: "wget --base=http://127.0.0.1:9999/ -i urls.txt https://example.com/x" }, root, PRIVACY_RULES.localHttp, allowed);
});

test("wget combined short groups end at operand-taking options such as -a", () => {
  // In "-qaO" the 'a' takes the remainder "O" of the token as its log file; O is
  // not an option here. A following protected URL stays a positional target and
  // must be recognized instead of being swallowed by a misread -O.
  rejects("shell", { command: "wget -qaO out.bin http://localhost:8000/x" }, root, PRIVACY_RULES.localHttp);
  rejects("shell", { command: "wget -qaO http://127.0.0.1:9999/y" }, root, PRIVACY_RULES.localHttp);
  assert.equal(checkPrivacy("shell", { command: "wget -qaO out.bin https://example.com/file" }, root), undefined);
});

test("wget operand-taking options do not overblock their own operands", () => {
  // The operand of a non-URL option is a local file or number, never fetched;
  // only positional URLs and URL-policy operands (-i, -B) are screened.
  assert.equal(checkPrivacy("shell", { command: "wget -a log.txt https://example.com/file" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -qa http://localhost:8000/x" }, root), undefined);
  assert.equal(checkPrivacy("shell", { command: "wget -Q10M https://example.org/a" }, root), undefined);
  rejects("shell", { command: "wget -Q10M http://localhost:8000/x" }, root, PRIVACY_RULES.localHttp);
});

test("cd options and env -C track the effective segment cwd", () => {
  rejects("shell", { command: "cd -- src && cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd -P src && cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cd -L src && cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "env -C src cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "env --chdir=src cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "env -C src cat alias/private.txt > /dev/null", workdir: root }, root, PRIVACY_RULES.sensitivePath);
});

test("env -C given multiple times resolves each value against the env entry cwd", () => {
  assert.equal(checkPrivacy("shell", { command: "env -C src -C . cat alias/private.txt", workdir: root }, root), undefined);
  rejects("shell", { command: "env -C src -C cx cat sample-item/synthetic.mp4", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  assert.equal(checkPrivacy("shell", { command: "env --chdir=src --chdir=. cat alias/private.txt", workdir: root }, root), undefined);
  rejects("shell", { command: "env -C src --chdir=cx cat sample-item/synthetic.mp4", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "env -C src env -C . cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
});

test("env -C attached operand resolves against the env entry cwd in mixed repetitions", () => {
  rejects("shell", { command: "env -Csrc cat alias/private.txt", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "env --chdir=src -Ccx cat sample-item/synthetic.mp4", workdir: root }, root, PRIVACY_RULES.sensitivePath);
  assert.equal(checkPrivacy("shell", { command: "env -Csrc -C. cat alias/private.txt", workdir: root }, root), undefined);
});

test("quoted symlink paths with spaces resolve to sensitive targets and redirects", () => {
  rejects("shell", { command: 'cat "sensitive dir/sample-item/synthetic.mp4"', workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: "cat 'my db'", workdir: root }, root, PRIVACY_RULES.protectedFile);
  rejects("shell", { command: 'cd "sensitive dir" && cat sample-item/synthetic.mp4', workdir: root }, root, PRIVACY_RULES.sensitivePath);
  rejects("shell", { command: '> "sensitive dir/out.txt"', workdir: root }, root, PRIVACY_RULES.sensitivePath);
});

test("absolute glob paths resolve symlinks before applying parent traversal", () => {
  rejects("glob", { pattern: `${root}/src/link/../private.txt` }, root, PRIVACY_RULES.sensitivePath);
  rejects("glob", { pattern: `${root}/src/link/../*.txt` }, root, PRIVACY_RULES.sensitivePath);
  assert.equal(checkPrivacy("glob", { pattern: join(root, "src", "*.jsx") }, root), undefined);
});

test("wildcard shell globs overlap configured blockedFilePatterns without hardcodes", () => {
  const custom = makeConfig({ blockedFilePatterns: ["catalog.db*"] });
  rejects("shell", { command: "cat data/*.db-wal" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "cat data/*.db-journal" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "cat catalog.db-wal" }, root, PRIVACY_RULES.protectedFile, custom);
  assert.equal(checkPrivacy("shell", { command: "cat data/*.txt" }, root, custom), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat src/*.jsx" }, root, custom), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat src/private-data.jsx" }, root, custom), undefined);
});

test("wildcard overlap accounts for ? wildcards without overblocking harmless paths", () => {
  const custom = makeConfig({ blockedFilePatterns: ["catalog.db*"] });
  rejects("shell", { command: "cat data/??????????-wal" }, root, PRIVACY_RULES.protectedFile, custom);
  rejects("shell", { command: "cat ??????????-wal" }, root, PRIVACY_RULES.protectedFile, custom);
  assert.equal(checkPrivacy("shell", { command: "cat data/*.txt" }, root, custom), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat src/*.jsx" }, root, custom), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat ?.txt" }, root, custom), undefined);
});

test("shell-expanded star globs cannot collide with dotfile-anchored protected patterns", () => {
  const secrets = makeConfig({ secrets: { protectedFiles: [".env", ".env.*", "*.pem", "*.key"] } });
  // Unquoted globs in ordinary pathname positions are expanded by the shell,
  // which never matches a leading ".", so these cannot hit ".env"/".env.*"
  // and must pass despite the lexical overlap.
  assert.equal(checkPrivacy("shell", { command: "wc -l docs/*.md", workdir: root }, root, secrets), undefined);
  assert.equal(checkPrivacy("shell", { command: "wc -l web/src/*.tsx", workdir: root }, root, secrets), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat **.md", workdir: root }, root, secrets), undefined);
  assert.equal(checkPrivacy("shell", { command: "cat *.md", workdir: root }, root, secrets), undefined);
  // Mixed quoting keeps the unquoted wildcard: the shell still expands the word.
  assert.equal(checkPrivacy("shell", { command: 'wc -l *.m"d"', workdir: root }, root, secrets), undefined);
  // Program-pattern positions keep the conservative overlap check regardless
  // of quoting: the shell passes unmatched patterns through unchanged, and
  // these program matchers match leading dots (verified against GNU
  // findutils, GNU grep, GNU tar, and Git).
  rejects("shell", { command: "find src -name '*.md'", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "find src -name '*.md' -exec cat {} +", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "find src -name *.md", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "find src -name*.md", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "find src -name \\*.md", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "grep -r --include=*.md TODO src", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "grep -r --include *.md TODO src", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "rg -g *.md TODO src", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "rg -g*.md TODO src", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "fd -g *.md src", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  // The token after -g is the glob; a following search-path position must keep
  // its ordinary glob protection (it must not be swallowed as a positional).
  // "README" has no glob meta, so only the search-path glob can trigger the
  // block — this distinguishes the search-path regression from the -g glob.
  rejects("shell", { command: "fd -g README *.pem", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  assert.equal(checkPrivacy("shell", { command: "fd -g README src", workdir: root }, root, secrets), undefined);
  rejects("shell", { command: "tar -cf out.tar --exclude=*.md .", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "git log --oneline -- *.py", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: 'git log --oneline -- "*.py"', workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "git checkout -- docs/*.md", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  // Quoted values in ordinary positions reach the program as literal text;
  // stay conservative there as well.
  rejects("shell", { command: 'wc -l "*.md"', workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: 'wc -l "*.m\"d\""', workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  // Globs that can still hit protected patterns stay blocked.
  rejects("shell", { command: "cat *.pem", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat *.key", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat .env*", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "cat .env.*", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
  rejects("shell", { command: "echo *", workdir: root }, root, PRIVACY_RULES.protectedFile, secrets);
});

test("protected-file glob conflicts carry the glob-specific cause", () => {
  const secrets = makeConfig({ secrets: { protectedFiles: [".env", ".env.*", "*.pem"] } });
  assert.throws(
    () => checkPrivacy("shell", { command: "cat *.pem", workdir: root }, root, secrets),
    (error) => {
      assert.equal(
        error.message,
        "PRIVACY_PROTECTED_FILE: glob may match a protected file",
      );
      return true;
    },
  );
  // Quoted, program-interpreted patterns keep the same glob cause.
  assert.throws(
    () => checkPrivacy("shell", { command: "find src -name '*.md'", workdir: root }, root, secrets),
    (error) => {
      assert.equal(
        error.message,
        "PRIVACY_PROTECTED_FILE: glob may match a protected file",
      );
      return true;
    },
  );
  // Direct (non-glob) accesses keep the generic cause.
  assert.throws(
    () => checkPrivacy("shell", { command: "cat .env", workdir: root }, root, secrets),
    (error) => {
      assert.equal(error.message, "PRIVACY_PROTECTED_FILE: file is protected");
      return true;
    },
  );
});

test("detects JSON-formatted credentials with quoted keys", () => {
  const neutral = { agent: "reviewer", model: "fictional-lab/imaginary-model" };
  rejects("subagent", { ...neutral, prompt: '{"token":"synthetic-only"}' }, root, PRIVACY_RULES.promptLeak);
  rejects("subagent", { ...neutral, prompt: '{"password": "synthetic-secret"}' }, root, PRIVACY_RULES.promptLeak);
  rejects("subagent", { ...neutral, prompt: '{"api_key": "synthetic-key"}' }, root, PRIVACY_RULES.promptLeak);
  rejects("subagent", { ...neutral, prompt: '{"Token":"synthetic-only"}' }, root, PRIVACY_RULES.promptLeak);
  assert.equal(checkPrivacy("subagent", { ...neutral, prompt: '{"token": "<token>"}' }, root), undefined);
  assert.equal(checkPrivacy("subagent", { ...neutral, prompt: '{"password": "redacted"}' }, root), undefined);
  assert.equal(
    checkPrivacy("subagent", { ...neutral, prompt: "the token and password fields are placeholders, never paste values here" }, root),
    undefined,
  );
});
