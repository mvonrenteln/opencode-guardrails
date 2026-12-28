import assert from "node:assert/strict";
import test from "node:test";
import { globToRegExp } from "../src/glob.mjs";

test("globToRegExp matches simple wildcards case-insensitively", () => {
  const pattern = globToRegExp("records.db*");
  assert.equal(pattern.test("records.db"), true);
  assert.equal(pattern.test("RECORDS.DB-wal"), true);
  assert.equal(pattern.test("cache.db"), false);
});

test("globToRegExp keeps single star inside one path segment", () => {
  const pattern = globToRegExp("*.env");
  assert.equal(pattern.test("local.env"), true);
  assert.equal(pattern.test("nested/local.env"), false);
  assert.equal(globToRegExp("**/.env").test("nested/deep/.env"), true);
  assert.equal(globToRegExp("**/.env").test(".env"), true);
});

test("globToRegExp supports question marks, classes and escapes", () => {
  assert.equal(globToRegExp("file?.txt").test("file1.txt"), true);
  assert.equal(globToRegExp("file?.txt").test("file10.txt"), false);
  assert.equal(globToRegExp("file[0-9].txt").test("file7.txt"), true);
  assert.equal(globToRegExp("file[!0-9].txt").test("filea.txt"), true);
  assert.equal(globToRegExp("a\\*b").test("a*b"), true);
  assert.equal(globToRegExp("a\\*b").test("axb"), false);
});

test("globToRegExp rejects malformed patterns", () => {
  for (const invalid of ["", "bad\\", "[unterminated", "[]", "[!]", "[z-a]", "a[\\"]) {
    assert.throws(() => globToRegExp(invalid), /INVALID_GLOB/);
  }
});
