import assert from "node:assert/strict";
import test from "node:test";
import { validateConfig } from "../src/config.mjs";
import { BROWSER_RULES, checkBrowser } from "../src/rules/browser.mjs";
import { checkPrivacy, PRIVACY_RULES } from "../src/rules/privacy.mjs";

const ev = (tool, input = {}, agent = "developer") => ({ tool, input, agent });

function denied(call, rule) {
  assert.throws(
    call,
    (error) =>
      error instanceof Error &&
      (error.message === rule || error.message.startsWith(`${rule}: `)),
  );
}

test("unhandled calls return false and still reach privacy in composition", () => {
  const root = "/tmp/opencode";
  const config = validateConfig({
    version: 1,
    privacy: {
      blockedPathComponents: ["private-data"],
      localHttp: { enabled: true, allowedOrigins: [] },
    },
  });
  for (const event of [
    ev("read", { filePath: "src/app.js" }),
    ev("webfetch", { url: "https://example.invalid/" }),
    ev("execute", { command: "echo hi" }),
    ev("execute", { code: "await fetch('https://example.invalid/data')" }),
  ]) {
    assert.equal(checkBrowser(event), false);
  }
  denied(
    () => checkPrivacy("webfetch", { url: "http://127.0.0.1:8000/api" }, root, config),
    PRIVACY_RULES.localHttp,
  );
  denied(
    () => checkPrivacy("read", { filePath: "private-data/synthetic.bin" }, root, config),
    PRIVACY_RULES.sensitivePath,
  );
});

test("native chrome MCP tools are always blocked, for every agent and origin", () => {
  const tools = [
    "chrome-devtools_navigate_page",
    "chrome_devtools_take_snapshot",
    "mcp__chrome-devtools__click",
    "chromeDevtoolsNavigatePage",
    "live-chrome_navigate_page",
    "live_chrome_click",
    "playwright_navigate_page",
    "mcp__playwright__browser_click",
    "browser_navigate",
    "playwright_browser_take_snapshot",
  ];
  for (const tool of tools) {
    for (const agent of ["developer", "coordinator", "live-tester"]) {
      denied(
        () => checkBrowser(ev(tool, { url: "http://127.0.0.1:8000/" }, agent)),
        BROWSER_RULES.AGENT_NOT_ALLOWED,
      );
    }
  }
});

test("code mode blocks local URLs, browser namespaces, and any live-tester code", () => {
  const blocked = [
    ["await fetch('http://127.0.0.1:8000/api')", "developer", BROWSER_RULES.CODE_ORIGIN],
    ["await fetch(`http://localhost:5173/`)", "developer", BROWSER_RULES.CODE_ORIGIN],
    ["const ws = new WebSocket('ws://127.0.0.1:8000/socket')", "developer", BROWSER_RULES.CODE_ORIGIN],
    ["const url = 'http://[::1]:8000/'", "developer", BROWSER_RULES.CODE_ORIGIN],
    ["await tools.live_chrome_navigate_page({})", "developer", BROWSER_RULES.AGENT_NOT_ALLOWED],
    ["await tools.chrome-devtools_navigate_page({})", "developer", BROWSER_RULES.AGENT_NOT_ALLOWED],
    ["await tools.playwright_browser_navigate({})", "developer", BROWSER_RULES.AGENT_NOT_ALLOWED],
    ["await tools.browser_click({})", "developer", BROWSER_RULES.AGENT_NOT_ALLOWED],
    ["await fetch('http://[fe80::1]:8000/')", "developer", BROWSER_RULES.CODE_ORIGIN],
    ["await fetch('http://[::ffff:7f00:1]:8000/')", "developer", BROWSER_RULES.CODE_ORIGIN],
    ["const value = 1", "live-tester", BROWSER_RULES.AGENT_NOT_ALLOWED],
  ];
  for (const [code, agent, rule] of blocked) {
    denied(() => checkBrowser(ev("execute", { code }, agent)), rule);
    // Raw-string code mode input is checked the same way.
    denied(() => checkBrowser(ev("execute", code, agent)), rule);
  }
  assert.equal(
    checkBrowser(ev("execute", { code: "const text = 'https://example.invalid/docs'" })),
    false,
  );
  assert.equal(checkBrowser(ev("execute", "const text = 'https://example.invalid/docs'")), false);
});
