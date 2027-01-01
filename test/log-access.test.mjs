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
  writeFileSync(join(logs, "sub", "nested.log"), "synthetic");
  writeFileSync(join(logs, "data.db"), "synthetic");
  writeFileSync(join(logs, "state.sqlite-wal"), "synthetic");
  writeFileSync(join(logs, ".env"), "synthetic");
  writeFileSync(join(logs, "cert.pem"), "synthetic");
  writeFileSync(join(outside, "note.log"), "synthetic");
  symlinkSync(logs, join(root, "alias-logs"));
  symlinkSync(outside, join(logs, "link-out"));
  symlinkSync(join(outside, "note.log"), join(logs, "link-file.log"));
  symlinkSync(join(logs, "data.db"), join(logs, "alias-db"));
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

test("allows read, grep and glob confined to a configured log root", () => {
  allows(read({ filePath: "logs/app.log" }));
  allows(read({ filePath: join(root, "logs", "sub", "nested.log") }));
  allows(read({ filePath: "alias-logs/app.log" }));
  allows(grep({ pattern: "error", path: "logs" }));
  allows(grep({ pattern: "error", path: "logs/sub", include: "*.log" }));
  allows(grep({ pattern: "error", path: join(root, "logs", "app.log") }));
  allows(glob({ pattern: "logs/*.log" }));
  allows(glob({ pattern: "logs/**/*.log" }));
  allows(glob({ pattern: "logs/sub/nested.log" }));
  allows(glob({ pattern: "*.log", path: "logs" }));
  allows(glob({ pattern: join(root, "logs", "*.log") }));
});

test("allows absolute external log roots and rejects them when not configured", () => {
  const external = mkdtempSync(join(TMP_BASE, "log-access-external-"));
  try {
    writeFileSync(join(external, "ext.log"), "synthetic");
    allows(read({ filePath: join(external, "ext.log") }), root, [external]);
    rejects(read({ filePath: join(external, "ext.log") }));
    rejects(read({ filePath: "logs/app.log" }), root, [external]);
  } finally {
    rmSync(external, { recursive: true, force: true });
  }
});

test("rejects other tools, aliases and malformed V2 arguments", () => {
  rejects({ tool: "shell", agent: "log-analyst", input: { command: "cat logs/app.log" } });
  rejects({ tool: "rg", agent: "log-analyst", input: { pattern: "x", path: "logs" } });
  rejects(null);
  rejects({ tool: "read", agent: "log-analyst" });
  rejects(read({ path: "logs/app.log" }));
  rejects(read({ file_path: "logs/app.log" }));
  rejects(read({ filePath: "" }));
  rejects(read({ filePath: 42 }));
  rejects(read({ filePath: "logs/app.log", path: "logs/app.log" }));
  rejects(read({ filePath: "logs/app.log", offset: "1" }));
  rejects(grep({ pattern: "x" }));
  rejects(grep({ path: "logs" }));
  rejects(grep({ pattern: "x", path: "logs", filePath: "logs/app.log" }));
  rejects(glob({}));
  rejects(glob({ pattern: "" }));
  rejects(glob({ pattern: "logs/*.log", include: "*.log" }));
});

test("rejects a mismatched or malformed agent identity", () => {
  rejects({ tool: "read", agent: "reviewer", input: { filePath: "logs/app.log" } });
  rejects({ tool: "read", agent: 42, input: { filePath: "logs/app.log" } });
});

test("rejects escapes via traversal, aliases, symlinks and unanchored patterns", () => {
  rejects(read({ filePath: "other/note.log" }));
  rejects(read({ filePath: "logs/../other/note.log" }));
  rejects(read({ filePath: join(root, "other", "note.log") }));
  rejects(read({ filePath: "logs/link-out/note.log" }));
  rejects(read({ filePath: "logs/link-file.log" }));
  rejects(read({ filePath: "../outside.log" }));
  rejects(read({ filePath: "C:\\logs\\app.log" }));
  rejects(read({ filePath: "logs\\app.log" }));
  rejects(grep({ pattern: "x", path: "logs/link-out" }));
  rejects(grep({ pattern: "x", path: "other" }));
  rejects(grep({ pattern: "x", path: "." }));
  rejects(grep({ pattern: "x", path: root }));
  rejects(glob({ pattern: "*.log" }));
  rejects(glob({ pattern: "**/*.log" }));
  rejects(glob({ pattern: "../*.log" }));
  rejects(glob({ pattern: "logs/../other/*.log" }));
  rejects(glob({ pattern: "logs/link-out/*.log" }));
  rejects(glob({ pattern: "logs/*/..//*.log" }));
  rejects(glob({ pattern: join(root, "other", "*.log") }));
  rejects(glob({ pattern: "logs/*.log", path: "other" }));
});

test("rejects databases and secrets even inside a log root", () => {
  rejects(read({ filePath: "logs/data.db" }));
  rejects(read({ filePath: "logs/state.sqlite-wal" }));
  rejects(read({ filePath: "logs/.env" }));
  rejects(read({ filePath: "logs/cert.pem" }));
  rejects(read({ filePath: "logs/alias-db" }));
  rejects(grep({ pattern: "x", path: "logs/data.db" }));
  rejects(grep({ pattern: "x", path: "logs", include: "*.db" }));
  rejects(grep({ pattern: "x", path: "logs", include: "logs/*.log" }));
  rejects(grep({ pattern: "x", path: "logs", include: "[" }));
  rejects(glob({ pattern: "logs/*.db" }));
  rejects(glob({ pattern: "logs/*.db*" }));
  rejects(glob({ pattern: "logs/**/*.sqlite" }));
  rejects(glob({ pattern: "logs/[a]pp.log" }));
  rejects(glob({ pattern: "logs/{app,other}.log" }));
});

test("rejects missing, malformed or overly broad logRoots configuration", () => {
  const event = read({ filePath: "logs/app.log" });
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
  rejects(event, "", LOG_ROOTS);
  rejects(event, 42, LOG_ROOTS);
});
