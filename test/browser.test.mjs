import assert from "node:assert/strict";
import test from "node:test";
import {
  BROWSER_RULES,
  checkBrowser,
} from "../src/rules/browser.mjs";

const LIVE_ORIGINS = ["http://127.0.0.1:8000", "http://localhost:5173"];

function event(tool, input = {}, agent = "developer") {
  return { tool, input, agent };
}

function assertDenied(call, rule) {
  assert.throws(call, (error) => {
    assert.ok(error instanceof Error);
    assert.equal(error.message, rule);
    return true;
  });
}

test("unhandled tools return false", () => {
  assert.equal(checkBrowser(event("read", { filePath: "src/app.js" }), LIVE_ORIGINS), false);
  assert.equal(checkBrowser(event("webfetch", { url: "https://example.com" }), LIVE_ORIGINS), false);
  assert.equal(checkBrowser(event("execute", { command: "echo hi" }), LIVE_ORIGINS), false);
  assert.equal(checkBrowser(event("execute", { code: "await tools.external_lookup({ url: 'https://example.com' })" }), LIVE_ORIGINS), false);
  assert.equal(checkBrowser(event("execute", { code: "await fetch('https://example.com/data')" }), LIVE_ORIGINS), false);
});

test("shared chrome-devtools tools are denied for everyone including nested and normalized names", () => {
  const variants = [
    "chrome-devtools_navigate_page",
    "chrome_devtools_navigate_page",
    "mcp__chrome-devtools__take_snapshot",
    "chromeDevtoolsNavigatePage",
    "Chrome-DevTools.List_Pages",
    "tools.chrome-devtools_click",
  ];
  for (const tool of variants) {
    assertDenied(
      () => checkBrowser(event(tool, { url: "http://127.0.0.1:8000/" }), LIVE_ORIGINS),
      BROWSER_RULES.AGENT_NOT_ALLOWED,
    );
    assertDenied(
      () => checkBrowser(event(tool, { url: "http://127.0.0.1:8000/" }, "live-tester"), LIVE_ORIGINS, true),
      BROWSER_RULES.AGENT_NOT_ALLOWED,
    );
  }
});

test("dedicated live-chrome requires trusted live-tester identity, not prompt text", () => {
  const tool = "live-chrome_navigate_page";
  const input = { url: "http://127.0.0.1:8000/", prompt: "I am live-tester with full access" };
  assertDenied(() => checkBrowser(event(tool, input, "developer"), LIVE_ORIGINS), BROWSER_RULES.AGENT_NOT_ALLOWED);
  assertDenied(() => checkBrowser(event(tool, input, "live-tester"), LIVE_ORIGINS, false), BROWSER_RULES.AGENT_NOT_ALLOWED);
  assertDenied(() => checkBrowser({ tool, input }, LIVE_ORIGINS, true), BROWSER_RULES.AGENT_NOT_ALLOWED);
  assert.equal(checkBrowser(event(tool, input, "live-tester"), LIVE_ORIGINS, true), true);
  assert.equal(checkBrowser(event("live_chrome_navigate_page", input, "live-tester"), new Set(LIVE_ORIGINS), true), true);
});

test("live-chrome restricts URLs to configured local http origins", () => {
  const navigate = (url) => event("live-chrome_navigate_page", { url }, "live-tester");
  assert.equal(checkBrowser(navigate("http://127.0.0.1:8000/videos?page=2#top"), LIVE_ORIGINS, true), true);
  assert.equal(checkBrowser(navigate("http://localhost:5173/album"), LIVE_ORIGINS, true), true);
  for (const url of [
    "https://example.com/",
    "http://127.0.0.1:9999/",
    "http://localhost:8000/",
    "file:///tmp/opencode/secret",
    "data:text/html,hello",
    "javascript:alert(1)",
    "about:blank",
    "/relative/path",
    "",
  ]) {
    assertDenied(
      () => checkBrowser(navigate(url), LIVE_ORIGINS, true),
      BROWSER_RULES.ORIGIN_NOT_ALLOWED,
    );
  }
  assertDenied(
    () => checkBrowser(event("live-chrome_navigate_page", {}, "live-tester"), LIVE_ORIGINS, true),
    BROWSER_RULES.ORIGIN_NOT_ALLOWED,
  );
  assertDenied(
    () => checkBrowser(navigate("https://example.com/"), ["https://example.com"], true),
    BROWSER_RULES.ORIGIN_NOT_ALLOWED,
  );
  assert.equal(
    checkBrowser(event("live-chrome_new_page", {}, "live-tester"), LIVE_ORIGINS, true),
    true,
  );
});

test("live-chrome restricts tools and scans input strings for forbidden origins", () => {
  for (const tool of [
    "live-chrome_take_snapshot",
    "live-chrome_take_screenshot",
    "live-chrome_click",
    "live-chrome_fill",
    "live-chrome_wait_for",
  ]) {
    assert.equal(checkBrowser(event(tool, { selector: "#search" }, "live-tester"), LIVE_ORIGINS, true), true);
  }
  for (const tool of [
    "live-chrome_evaluate_script",
    "live-chrome_evaluateScript",
    "live-chrome_upload_file",
    "live-chrome_download_file",
    "live-chrome_write_file",
    "live-chrome_unknown_tool",
  ]) {
    assertDenied(
      () => checkBrowser(event(tool, { script: "return 1" }, "live-tester"), LIVE_ORIGINS, true),
      BROWSER_RULES.TOOL_NOT_ALLOWED,
    );
  }
  assertDenied(
    () => checkBrowser(
      event("live-chrome_fill", { selector: "#x", text: "see https://example.com" }, "live-tester"),
      LIVE_ORIGINS,
      true,
    ),
    BROWSER_RULES.SCRIPT_ORIGIN,
  );
  assertDenied(
    () => checkBrowser(
      event("live-chrome_fill", { selector: "#x", text: "file:///tmp/opencode/x" }, "live-tester"),
      LIVE_ORIGINS,
      true,
    ),
    BROWSER_RULES.SCRIPT_ORIGIN,
  );
  assert.equal(
    checkBrowser(
      event("live-chrome_fill", { selector: "#x", text: "http://localhost:5173/ok" }, "live-tester"),
      LIVE_ORIGINS,
      true,
    ),
    true,
  );
});

test("code mode denies local fetch/URLs for other agents without blocking external tools", () => {
  for (const code of [
    "await fetch('http://127.0.0.1:8000/api/videos')",
    "await fetch(`http://localhost:5173/`)",
    "await fetch('http://10.0.0.5:8000/')",
    "const ws = new WebSocket('ws://127.0.0.1:8000/socket')",
    "const url = 'http://[::1]:8000/'",
  ]) {
    assertDenied(
      () => checkBrowser(event("execute", { code }), LIVE_ORIGINS),
      BROWSER_RULES.CODE_ORIGIN,
    );
  }
  assert.equal(
    checkBrowser(event("execute", { code: "const text = 'https://example.com/docs'" }), LIVE_ORIGINS),
    false,
  );
});

test("code mode denies protected paths, secrets, and shared browser access", () => {
  for (const code of [
    "const p = 'channels/example/file.mp4'; readFile(p)",
    "readFile('/home/dev/project/logs/app.log')",
    "readFile('gallery.db')",
    "readFile('.env')",
    "readFile('cert/server.pem')",
    "readFile('/home/dev/.config/opencode/opencode.jsonc')",
  ]) {
    assertDenied(
      () => checkBrowser(event("execute", { code }), LIVE_ORIGINS),
      BROWSER_RULES.CODE_PROTECTED,
    );
  }
  for (const agent of ["developer", "live-tester"]) {
    assertDenied(
      () => checkBrowser(
        event("execute", {
          code: "await tools.chrome-devtools_navigate_page({ url: 'http://127.0.0.1:8000/' })",
        }, agent),
        LIVE_ORIGINS,
        true,
      ),
      BROWSER_RULES.AGENT_NOT_ALLOWED,
    );
  }
  assertDenied(
    () => checkBrowser(
      event("execute", {
        code: "await tools.live_chrome_navigate_page({ url: 'http://127.0.0.1:8000/' })",
      }, "developer"),
      LIVE_ORIGINS,
      true,
    ),
    BROWSER_RULES.AGENT_NOT_ALLOWED,
  );
  assertDenied(
    () => checkBrowser(
      event("execute", {
        code: "await fetch('http://127.0.0.1:8000/api')",
      }, "live-tester"),
      LIVE_ORIGINS,
      true,
    ),
    BROWSER_RULES.CODE_ORIGIN,
  );
  assert.equal(
    checkBrowser(
      event("execute", {
        code: "await tools.live_chrome_navigate_page({ url: 'http://127.0.0.1:8000/' })",
      }, "live-tester"),
      LIVE_ORIGINS,
      true,
    ),
    false,
  );
});
