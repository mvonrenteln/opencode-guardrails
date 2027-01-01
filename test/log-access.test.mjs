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
  for (const name of ["app.log", "app.log.1", "app.log.2026-01-01", "notes.txt.2", "secret.log", "credentials.txt", "data.db", "state.sqlite-wal", ".env", "cert.pem", "readme.md"]) {
    writeFileSync(join(logs, name), "synthetic");
  }
  writeFileSync(join(logs, "sub", "nested.log"), "synthetic");
  writeFileSync(join(outside, "note.log"), "synthetic");
  symlinkSync(logs, join(root, "alias-logs"));
  symlinkSync(outside, join(logs, "link-out"));
  symlinkSync(join(logs, "sub"), join(logs, "link-sub"));
  symlinkSync(join(outside, "note.log"), join(logs, "link-file.log"));
  symlinkSync(join(logs, "data.db"), join(logs, "alias-to-db.log"));
  symlinkSync(join(logs, "secret.log"), join(logs, "alias-secret.log"));
  symlinkSync(join(logs, "credentials.txt"), join(logs, "innocent.log"));
  symlinkSync("loop", join(logs, "loop"));
  symlinkSync(root, join(root, "rootlink"));
  return root;
}

const root = fixture();
const LOG_ROOTS = ["logs"];
const read = (input, extra = {}) => ({ tool: "read", agent: "log-analyst", input, ...extra });

test.after(() => rmSync(root, { recursive: true, force: true }));

function rejects(event, ...args) {
  assert.throws(
    () => checkLogAccess(event, args.length > 0 ? args[0] : root, args.length > 1 ? args[1] : LOG_ROOTS),
    (error) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message, LOG_ACCESS_DENIED);
      assert.ok(!error.message.includes(root) && !error.message.includes("synthetic"));
      return true;
    },
  );
}
function allows(event, rootArg = root, roots = LOG_ROOTS) {
  assert.equal(checkLogAccess(event, rootArg, roots), undefined);
}

test("only V2 read {path} is accepted; every other tool or shape denies", () => {
  allows(read({ path: "logs/app.log" }));
  allows(read({ path: join(root, "logs", "sub", "nested.log") }));
  rejects(read({ filePath: "logs/app.log" }));
  rejects(read({ file_path: "logs/app.log" }));
  rejects(read({}));
  rejects(read({ path: "" }));
  rejects(read({ path: 42 }));
  rejects(read({ path: "logs/app.log", offset: 1 }));
  rejects(read({ path: "logs/app.log", pattern: "x" }));
  rejects({ tool: "grep", agent: "log-analyst", input: { pattern: "x", path: "logs/app.log" } });
  rejects({ tool: "glob", agent: "log-analyst", input: { pattern: "logs/*.log" } });
  rejects({ tool: "shell", agent: "log-analyst", input: { command: "cat logs/app.log" } });
  rejects(null);
  rejects({ tool: "read", agent: "log-analyst" });
  rejects({ tool: "read", agent: "reviewer", input: { path: "logs/app.log" } });
  rejects({ tool: "read", agent: 42, input: { path: "logs/app.log" } });
});

test("allows normal and rotated log filenames only", () => {
  allows(read({ path: "logs/app.log" }));
  allows(read({ path: "logs/app.log.1" }));
  allows(read({ path: "logs/app.log.2026-01-01" }));
  allows(read({ path: "logs/notes.txt.2" }));
  for (const name of ["readme.md", "data.db", "state.sqlite-wal", ".env", "cert.pem"]) {
    rejects(read({ path: `logs/${name}` }));
  }
});

test("sensitive-stem log names deny, also via aliases", () => {
  rejects(read({ path: "logs/secret.log" }));
  rejects(read({ path: "logs/credentials.txt" }));
  rejects(read({ path: "logs/alias-secret.log" }));
  rejects(read({ path: "logs/innocent.log" }));
  rejects(read({ path: "logs/alias-to-db.log" }));
});

test("directories, missing paths, dot segments and symlink loops deny fail-closed", () => {
  rejects(read({ path: "logs" }));
  rejects(read({ path: "logs/sub" }));
  rejects(read({ path: "logs/missing.log" }));
  rejects(read({ path: "logs/loop" }));
  rejects(read({ path: "logs/./app.log" }));
  rejects(read({ path: "logs/sub/../app.log" }));
  rejects(read({ path: "logs//app.log" }));
  rejects(read({ path: "../outside.log" }));
  rejects(read({ path: "C:\\logs\\app.log" }));
  rejects(read({ path: "logs\\app.log" }));
});

test("alias escapes and symlinked parents deny", () => {
  rejects(read({ path: "other/note.log" }));
  rejects(read({ path: join(root, "other", "note.log") }));
  rejects(read({ path: "logs/link-out/note.log" }));
  rejects(read({ path: "logs/link-sub/nested.log" }));
  rejects(read({ path: "logs/link-file.log" }));
  rejects(read({ path: "alias-logs/app.log" }));
});

test("symlink roots, parents and replaced targets deny; real mount configured directly allows", () => {
  const event = read({ path: "logs/app.log" });
  rejects(event, root, ["alias-logs"]);
  rejects(event, root, [join(root, "alias-logs")]);
  rejects(event, root, ["alias-logs/sub"]);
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

test("absolute external log roots allow only when explicitly configured", () => {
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

test("missing, malformed or overly broad logRoots configuration denies", () => {
  const event = read({ path: "logs/app.log" });
  for (const roots of [undefined, [], "logs", [42], [""], ["*"], ["logs/*.log"], ["/"], ["."], [root], ["no-such-dir"], ["logs/app.log"]]) {
    rejects(event, root, roots);
  }
  rejects(event, "", LOG_ROOTS);
  rejects(event, 42, LOG_ROOTS);
  rejects(event, join(root, "logs", "missing-root"), LOG_ROOTS);
});
