import assert from "node:assert/strict";
import test from "node:test";

import { filterFacts } from "../src/rules/facts.mjs";

const NO_RESIDUAL = Object.freeze({ kind: "unknown", count: null });
const FALLBACK = Object.freeze({
  facts: "",
  incomplete: true,
  restoration: "unknown",
  residual: NO_RESIDUAL,
});

function payload(fields) {
  return JSON.stringify(fields);
}

test("specialist roles are exact: aliases fall back instead of being authorized", () => {
  const clean = payload({ facts: "p95 latency stayed at 842 ms over 1284 calls.", incomplete: false });
  for (const role of [" Log-Analyst ", "LOG-ANALYST", "live_tester", "Live-Tester"]) {
    assert.deepEqual(filterFacts(clean, role), FALLBACK);
  }
});

test("passes clean technical observations for both specialist roles", () => {
  const facts =
    "Bei 1.284 Aufrufen lag das 95. Perzentil bei 842 ms; ab 16 parallelen Aufrufen traten Timeouts im Connection Pool auf. Sample window: 60 minutes, 3 missing values.";

  assert.deepEqual(filterFacts(payload({ facts, incomplete: false }), "log-analyst"), {
    facts,
    incomplete: false,
    restoration: "none",
    residual: NO_RESIDUAL,
  });
  assert.deepEqual(
    filterFacts(payload({ facts, incomplete: true, restoration: "pending", residual: { kind: "setting", count: 2 } }), "live-tester"),
    { facts, incomplete: true, restoration: "pending", residual: { kind: "setting", count: 2 } },
  );
});

test("discards the entire facts string on any sensitive hit but keeps restoration and residual", () => {
  const lines = [
    "The p95 latency stayed at 842 ms over 1284 calls.",
    "Path channels/synthetic-user/clip-synthetic.mp4 failed.",
    "2027-01-01T10:11:12 ERROR service.api: failure for media 7312345678901234567",
    "Windows path C:\\data\\synthetic\\clip.mp4 failed.",
    'User @synthetic_user viewed titled "A Very Private Synthetic Sunset Title" today.',
    "Secret password=SYNTHETIC-SECRET-99 expired.",
    "access_token=SYNTHETIC was presented.",
    "channel_id=SYNTHETIC was presented.",
    "Password:",
    "SYNTHETIC-NEXT-LINE-VALUE",
    "Title: First. Synthetic Sunset.",
    'Payload {"child":"SYNTHETIC-PAYLOAD"} received.',
    "Attachment data:image/png;base64,iVBORSYNTHETICDATA failed.",
    "Endpoint https://user:SYNTHETIC-PASS@127.0.0.1:8000/api/items/7312345678901234567 responded.",
    "File report-synthetic.json was written.",
    "Contact synthetic.user@example.com after the run.",
    'Markup <div class="SYNTHETIC-DOM"> appeared.',
    "Titel: Ein sehr privater synthetischer Sonnentitel heute.",
    "Passwort=SYNTHETIC-DE-PASS abgelaufen.",
    "Path synthetic-channel/synthetic-item failed.",
  ];
  const result = filterFacts(
    payload({
      facts: lines.join("\n"),
      incomplete: false,
      restoration: "pending",
      residual: { kind: "favorite", count: 3 },
    }),
    "live-tester",
  );

  assert.deepEqual(result, {
    facts: "",
    incomplete: true,
    restoration: "pending",
    residual: { kind: "favorite", count: 3 },
  });
  assert.ok(!JSON.stringify(result).includes("SYNTHETIC"));
});

const ISOLATED_CASES = [
  ["access_token assignment", "access_token=SYNTHETIC_ACCESS"],
  ["channel_id assignment", "channel_id=SYNTHETIC_CHANNEL"],
  ["password value on next line", "Password:\nSYNTHETIC_PASSWORD_NEXT_LINE"],
  ["password assignment", "password=SYNTHETIC_PASSWORD"],
  ["token assignment", "token=SYNTHETIC_TOKEN"],
  ["secret value on next line", "Secret:\nSYNTHETIC_SECRET_NEXT_LINE"],
  ["title continuation across sentences", "Title: First. Synthetic Sunset."],
  ["title single line", "Title: Synthetic Sunset"],
  ["standalone password label without compound prefix", "password: xxxxxxxxx"],
];

for (const [name, snippet] of ISOLATED_CASES) {
  test(`isolated sensitive case discards the whole facts string: ${name}`, () => {
    const result = filterFacts(
      payload({ facts: `p95 was 842 ms. ${snippet}`, incomplete: false }),
      "log-analyst",
    );
    assert.deepEqual(
      result,
      { facts: "", incomplete: true, restoration: "none", residual: NO_RESIDUAL },
      name,
    );
    assert.ok(!JSON.stringify(result).includes("SYNTHETIC"), name);
  });
}

test("fails closed with the constant fallback for malformed or untrusted input", () => {
  const valid = payload({ facts: "p95 was 842 ms.", incomplete: false, restoration: "restored" });
  const cases = [
    ["{not json SYNTHETIC-MARKER", "log-analyst"],
    ["", "log-analyst"],
    [payload(["array"]), "log-analyst"],
    [payload("just a string"), "live-tester"],
    ["null", "live-tester"],
    [valid, "developer"],
    [valid, undefined],
    [valid, null],
    [payload({ facts: "x".repeat(70_000), incomplete: false, restoration: "restored", residual: { kind: "tag", count: 1 } }), "live-tester"],
  ];
  for (const [value, role] of cases) {
    const result = filterFacts(value, role);
    assert.deepEqual(result, FALLBACK);
    assert.ok(!JSON.stringify(result).includes("SYNTHETIC-MARKER"));
  }
  for (const value of [undefined, null, 42, {}, [], Symbol("x")]) {
    assert.deepEqual(filterFacts(value, "log-analyst"), FALLBACK);
  }
  assert.deepEqual(filterFacts(valid, { toString() { throw new Error("boom SYNTHETIC"); } }), FALLBACK);
});

test("unexpected fields void the facts but keep valid restoration and residual separate", () => {
  const withExtra = filterFacts(
    payload({
      facts: "p95 was 842 ms.",
      incomplete: false,
      restoration: "pending",
      residual: { kind: "tag", count: 1 },
      rawLog: "SYNTHETIC-RAW-LINE",
    }),
    "live-tester",
  );
  assert.deepEqual(withExtra, {
    facts: "",
    incomplete: true,
    restoration: "pending",
    residual: { kind: "tag", count: 1 },
  });

  const withProto = filterFacts(
    '{"facts":"p95 was 842 ms.","incomplete":false,"restoration":"none","__proto__":{"x":1}}',
    "live-tester",
  );
  assert.deepEqual(withProto, { facts: "", incomplete: true, restoration: "none", residual: NO_RESIDUAL });
});

test("type violations stay in their own channel", () => {
  const clean = "p95 was 842 ms over 1284 calls.";

  assert.deepEqual(
    filterFacts(payload({ facts: 123, incomplete: false, restoration: "pending", residual: { kind: "rating", count: 4 } }), "live-tester"),
    { facts: "", incomplete: true, restoration: "pending", residual: { kind: "rating", count: 4 } },
  );
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: "yes", restoration: "none" }), "live-tester"),
    { facts: clean, incomplete: true, restoration: "none", residual: NO_RESIDUAL },
  );
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: false, restoration: "done" }), "live-tester"),
    { facts: clean, incomplete: true, restoration: "unknown", residual: NO_RESIDUAL },
  );
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: false, restoration: "none" }), "log-analyst"),
    { facts: clean, incomplete: true, restoration: "none", residual: NO_RESIDUAL },
  );
});

test("residual is retained only for a pending live restoration and validated per field", () => {
  const clean = "p95 was 842 ms over 1284 calls.";
  const run = (fields, role = "live-tester") =>
    filterFacts(payload({ facts: clean, incomplete: false, ...fields }), role);

  // Pending without a residual description is incomplete; restored/none need none.
  assert.deepEqual(run({ restoration: "pending" }), {
    facts: clean, incomplete: true, restoration: "pending", residual: NO_RESIDUAL,
  });
  assert.deepEqual(run({ restoration: "restored" }), {
    facts: clean, incomplete: false, restoration: "restored", residual: NO_RESIDUAL,
  });
  // Unknown restoration state: a supplied residual is not trusted.
  assert.deepEqual(run({ residual: { kind: "favorite", count: 3 } }), {
    facts: clean, incomplete: true, restoration: "unknown", residual: NO_RESIDUAL,
  });
  // Restored: no residual remains, so a supplied one is discarded as contradictory.
  assert.deepEqual(run({ restoration: "restored", residual: { kind: "favorite", count: 3 } }), {
    facts: clean, incomplete: true, restoration: "restored", residual: NO_RESIDUAL,
  });
  // Per-field validation while pending: kind is the kind of un-restored write;
  // an unknown scope is null, never a misleading zero.
  assert.deepEqual(run({ restoration: "pending", residual: { kind: "latency", count: 5 } }), {
    facts: clean, incomplete: true, restoration: "pending", residual: { kind: "unknown", count: 5 },
  });
  for (const count of [0, -1, 1.5, 1_000_001, null]) {
    assert.deepEqual(run({ restoration: "pending", residual: { kind: "collection", count } }), {
      facts: clean, incomplete: true, restoration: "pending", residual: { kind: "collection", count: null },
    });
  }
  assert.deepEqual(run({ restoration: "pending", residual: { kind: "other" } }), {
    facts: clean, incomplete: true, restoration: "pending", residual: { kind: "other", count: null },
  });
  assert.deepEqual(run({ restoration: "pending", residual: { kind: "favorite", count: 3, extra: 1 } }), {
    facts: clean, incomplete: true, restoration: "pending", residual: NO_RESIDUAL,
  });
  assert.deepEqual(run({ restoration: "pending", residual: "favorite" }), {
    facts: clean, incomplete: true, restoration: "pending", residual: NO_RESIDUAL,
  });
  // The log analyst has no residual workflow.
  assert.deepEqual(run({ residual: { kind: "favorite", count: 3 } }, "log-analyst"), {
    facts: clean, incomplete: true, restoration: "none", residual: NO_RESIDUAL,
  });
});

test("does not flag ordinary technical wording including percentile shorthands", () => {
  const facts =
    "The HTTP/1.1 sample (n=1284) showed api_read_p95 at 842 ms and read/write share errors and/or timeouts; the Node.js runtime stayed stable. p50/p95/p99 were 1, 2 and 3 ms.";
  assert.deepEqual(filterFacts(payload({ facts, incomplete: false, restoration: "none" }), "live-tester"), {
    facts,
    incomplete: false,
    restoration: "none",
    residual: NO_RESIDUAL,
  });
});

test("preserves an explicitly complete empty report", () => {
  assert.deepEqual(
    filterFacts(payload({ facts: "", incomplete: false, restoration: "none" }), "live-tester"),
    { facts: "", incomplete: false, restoration: "none", residual: NO_RESIDUAL },
  );
});
