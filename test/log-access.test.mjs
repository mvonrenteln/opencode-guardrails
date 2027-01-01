import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { checkLogAccess, LOG_ACCESS_DENIED } from "../src/rules/log-access.mjs";

const TMP_BASE = "/tmp/opencode";

function fixture() {
  mkdirSync(TMP_BASE, { recursive: true });
  const root = mkdtempSync(join(TMP_BASE, "log-access-"));
  const logs = join(root, "logs");
  const outside = join(root, "other");
  mkdirSync(join(logs, "sub"), { recursive: true });
  mkdirSync(outside, { recursive: true });
  writeFileSync(join(logs, "app.log"), "synthetic");
  writeFileSync(join(logs, "app.log.1"), "synthetic");
  writeFileSync(join(logs, "app.log.2026-01-01"), "synthetic");
  writeFileSync(join(logs, "notes.txt.2"), "synthetic");
  writeFileSync(join(logs, "sub", "nested.log"), "synthetic");
  writeFileSync(join(logs, "data.db"), "synthetic");
  writeFileSync(join(logs, "state.sqlite-wal"), "synthetic");
  writeFileSync(join(logs, ".env"), "synthetic");
  writeFileSync(join(logs, "cert.pem"), "synthetic");
  writeFileSync(join(logs, "readme.md"), "synthetic");
  writeFileSync(join(logs, "secret.log"), "synthetic");
  writeFileSync(join(logs, "credentials.txt"), "synthetic");
  writeFileSync(join(outside, "note.log"), "synthetic");
  symlinkSync(logs, join(root, "alias-logs"));
  symlinkSync(outside, join(logs, "link-out"));
  symlinkSync(join(logs, "sub"), join(logs, "link-sub"));
  symlinkSync(join(outside, "note.log"), join(logs, "link-file.log"));
  symlinkSync(join(logs, "data.db"), join(logs, "alias-db"));
  symlinkSync(join(logs, "data.db"), join(logs, "alias-to-db.log"));
  symlinkSync(join(logs, "secret.log"), join(logs, "alias-secret.log"));
  symlinkSync(join(logs, "credentials.txt"), join(logs, "innocent.log"));
  symlinkSync("loop", join(logs, "loop"));
  symlinkSync(root, join(root, "rootlink"));
  return root;
}

const root = fixture();
const LOG_ROOTS = ["logs"];

test.after(() => rmSync(root, { recursive: true, force: true }));

function rejects(event, ...args) {
  const actualRoot = args.length > 0 ? args[0] : root;
  const actualRoots = args.length > 1 ? args[1] : LOG_ROOTS;
  assert.throws(
    () => checkLogAccess(event, actualRoot, actualRoots),
    (error) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message, LOG_ACCESS_DENIED);
      assert.ok(!error.message.includes(root));
      assert.ok(!error.message.includes("synthetic"));
      return true;
    },
  );
}

function allows(event, rootArg = root, roots = LOG_ROOTS) {
  assert.equal(checkLogAccess(event, rootArg, roots), undefined);
}

const read = (input, extra = {}) => ({ tool: "read", agent: "log-analyst", input, ...extra });
const grep = (input, extra = {}) => ({ tool: "grep", agent: "log-analyst", input, ...extra });
const glob = (input, extra = {}) => ({ tool: "glob", agent: "log-analyst", input, ...extra });

test("V2 contract: read/grep/glob use path, pattern and include", () => {
  allows(read({ path: "logs/app.log" }));
  allows(read({ path: "logs/app.log", offset: 0, limit: 50 }));
  allows(read({ path: join(root, "logs", "sub", "nested.log") }));
  rejects(read({ filePath: "logs/app.log" }));
  rejects(read({ file_path: "logs/app.log" }));
  rejects(read({}));
  rejects(read({ path: "" }));
  rejects(read({ path: 42 }));
  rejects(read({ path: "logs/app.log", offset: "1" }));
  rejects(read({ path: "logs/app.log", filePath: "logs/app.log" }));
  allows(grep({ pattern: "error", path: "logs/app.log" }));
  allows(grep({ pattern: "error", path: "logs/app.log", include: "*.log" }));
  allows(grep({ pattern: "error", path: "logs/app.log", include: "*" }));
  rejects(grep({ pattern: "error" }));
  rejects(grep({ path: "logs/app.log" }));
  rejects(grep({ pattern: "error", path: "logs/app.log", filePath: "logs/app.log" }));
  allows(glob({ pattern: "logs/*.log" }));
  allows(glob({ pattern: "logs/sub/*.log" }));
  allows(glob({ pattern: "logs/app.log" }));
  allows(glob({ pattern: "*.log", path: "logs" }));
  allows(glob({ pattern: "*.txt", path: "logs/sub" }));
  allows(glob({ pattern: join(root, "logs", "*.log") }));
  rejects(glob({ pattern: "logs/*.log", include: "*.log" }));
  rejects({ tool: "shell", agent: "log-analyst", input: { command: "cat logs/app.log" } });
  rejects({ tool: "rg", agent: "log-analyst", input: { pattern: "x", path: "logs/app.log" } });
  rejects(null);
  rejects({ tool: "read", agent: "log-analyst" });
});

test("allows normal and rotated log filenames only", () => {
  allows(read({ path: "logs/app.log" }));
  allows(read({ path: "logs/app.log.1" }));
  allows(read({ path: "logs/app.log.2026-01-01" }));
  allows(read({ path: "logs/notes.txt.2" }));
  rejects(read({ path: "logs/readme.md" }));
  rejects(read({ path: "logs/data.db" }));
  rejects(read({ path: "logs/state.sqlite-wal" }));
  rejects(read({ path: "logs/.env" }));
  rejects(read({ path: "logs/cert.pem" }));
});

test("R3 regression: sensitive-stem log names deny, also via aliases and globs", () => {
  rejects(read({ path: "logs/secret.log" }));
  rejects(read({ path: "logs/credentials.txt" }));
  rejects(read({ path: "logs/alias-secret.log" }));
  rejects(read({ path: "logs/innocent.log" }));
  rejects(grep({ pattern: "x", path: "logs/secret.log" }));
  rejects(grep({ pattern: "x", path: "logs/credentials.txt" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "secret*.log" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "s*.log" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "*secret*.log" }));
  rejects(glob({ pattern: "logs/secret.log" }));
  rejects(glob({ pattern: "logs/credentials.txt" }));
  rejects(glob({ pattern: "logs/secret*.log" }));
  rejects(glob({ pattern: "logs/s*.log" }));
  rejects(glob({ pattern: "logs/c*.txt" }));
  rejects(glob({ pattern: "logs/*secret*.log" }));
  allows(glob({ pattern: "logs/*.log" }));
  allows(glob({ pattern: "logs/app*.log" }));
});

test("rejects directories, missing paths and symlink loops (fail closed)", () => {
  rejects(read({ path: "logs" }));
  rejects(read({ path: "logs/sub" }));
  rejects(read({ path: "logs/missing.log" }));
  rejects(read({ path: "logs/loop" }));
  rejects(grep({ pattern: "x", path: "logs" }));
  rejects(grep({ pattern: "x", path: "logs/sub" }));
  rejects(grep({ pattern: "x", path: "logs/missing.log" }));
});

test("rejects alias escapes, symlinked parents and protected real basenames", () => {
  rejects(read({ path: "other/note.log" }));
  rejects(read({ path: "logs/../other/note.log" }));
  rejects(read({ path: "logs/sub/../app.log" }));
  rejects(read({ path: "logs/./app.log" }));
  rejects(read({ path: join(root, "other", "note.log") }));
  rejects(read({ path: "logs/link-out/note.log" }));
  rejects(read({ path: "logs/link-sub/nested.log" }));
  rejects(read({ path: "logs/link-file.log" }));
  rejects(read({ path: "alias-logs/app.log" }));
  rejects(read({ path: "logs/alias-db" }));
  rejects(read({ path: "logs/alias-to-db.log" }));
  rejects(read({ path: "../outside.log" }));
  rejects(read({ path: "C:\\logs\\app.log" }));
  rejects(read({ path: "logs\\app.log" }));
  rejects(grep({ pattern: "x", path: "logs/data.db" }));
  rejects(grep({ pattern: "x", path: "logs/link-out" }));
  rejects(grep({ pattern: "x", path: "." }));
  rejects(grep({ pattern: "x", path: root }));
  rejects(glob({ pattern: "alias-logs/*.log" }));
  rejects(glob({ pattern: "*.log", path: "alias-logs" }));
});

test("grep include must be an allowlisted log filename glob", () => {
  allows(grep({ pattern: "x", path: "logs/app.log", include: "*.log" }));
  allows(grep({ pattern: "x", path: "logs/app.log", include: "app.log" }));
  allows(grep({ pattern: "x", path: "logs/app.log", include: "*.log.1" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "*.db" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "*.log.*" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "logs/*.log" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "[" }));
  rejects(grep({ pattern: "x", path: "logs/app.log", include: "*.md" }));
});

test("glob is allowed only when demonstrably safe", () => {
  allows(glob({ pattern: "logs/*.log" }));
  allows(glob({ pattern: "logs/*.txt" }));
  allows(glob({ pattern: "logs/app.log.1" }));
  allows(glob({ pattern: "logs/sub/nested.log" }));
  allows(glob({ pattern: join(root, "logs", "sub", "*.log") }));
  rejects(glob({ pattern: "logs/**/*.log" }));
  rejects(glob({ pattern: "logs/**" }));
  rejects(glob({ pattern: "logs/*" }));
  rejects(glob({ pattern: "**/*.log" }));
  rejects(glob({ pattern: "*.log" }));
  rejects(glob({ pattern: "logs/*/nested.log" }));
  rejects(glob({ pattern: "logs/*.db" }));
  rejects(glob({ pattern: "logs/*.db*" }));
  rejects(glob({ pattern: "logs/*.log.*" }));
  rejects(glob({ pattern: "logs/alias-to-db.log" }));
  rejects(glob({ pattern: "logs/link-out/*.log" }));
  rejects(glob({ pattern: "logs/link-sub/*.log" }));
  rejects(glob({ pattern: "logs/../other/*.log" }));
  rejects(glob({ pattern: "logs/./app.log" }));
  rejects(glob({ pattern: "logs//app.log" }));
  rejects(glob({ pattern: "../*.log" }));
  rejects(glob({ pattern: join(root, "other", "*.log") }));
  rejects(glob({ pattern: "logs/[a]pp.log" }));
  rejects(glob({ pattern: "logs/{app,other}.log" }));
  rejects(glob({ pattern: "logs/*.log", path: "other" }));
  rejects(glob({ pattern: "logs/*.log", path: "logs/app.log" }));
  rejects(glob({ pattern: join(root, "logs", "*.log"), path: "logs" }));
  rejects(glob({ pattern: "logs/missing.log" }));
});

test("R4 regression: symlink roots, parents and replaced targets deny", () => {
  const event = read({ path: "logs/app.log" });
  rejects(event, root, ["alias-logs"]);
  rejects(event, root, [join(root, "alias-logs")]);
  rejects(event, root, ["alias-logs/sub"]);
  rejects(read({ path: join(root, "alias-logs", "app.log") }), root, [join(root, "alias-logs")]);
  rejects(event, join(root, "rootlink"), LOG_ROOTS);
  const swap = join(root, "swaproot");
  try {
    symlinkSync(join(root, "logs"), swap);
    rejects(event, root, [swap]);
    rmSync(swap);
    symlinkSync(join(root, "other"), swap);
    rejects(event, root, [swap]);
  } finally {
    rmSync(swap, { force: true });
  }
  allows(read({ path: join(root, "logs", "app.log") }), root, [join(root, "logs")]);
});

test("allows absolute external log roots and rejects them when not configured", () => {
  const external = mkdtempSync(join(TMP_BASE, "log-access-external-"));
  try {
    writeFileSync(join(external, "ext.log"), "synthetic");
    allows(read({ path: join(external, "ext.log") }), root, [external]);
    rejects(read({ path: join(external, "ext.log") }));
    rejects(read({ path: "logs/app.log" }), root, [external]);
  } finally {
    rmSync(external, { recursive: true, force: true });
  }
});

test("rejects a mismatched or malformed agent identity", () => {
  rejects({ tool: "read", agent: "reviewer", input: { path: "logs/app.log" } });
  rejects({ tool: "read", agent: 42, input: { path: "logs/app.log" } });
});

test("rejects missing, malformed or overly broad logRoots configuration", () => {
  const event = read({ path: "logs/app.log" });
  rejects(event, root, undefined);
  rejects(event, root, []);
  rejects(event, root, "logs");
  rejects(event, root, [42]);
  rejects(event, root, [""]);
  rejects(event, root, ["*"]);
  rejects(event, root, ["logs/*.log"]);
  rejects(event, root, ["/"]);
  rejects(event, root, ["."]);
  rejects(event, root, [root]);
  rejects(event, root, ["no-such-dir"]);
  rejects(event, root, ["logs/app.log"]);
  rejects(event, "", LOG_ROOTS);
  rejects(event, 42, LOG_ROOTS);
  rejects(event, join(root, "logs", "missing-root"), LOG_ROOTS);
});
