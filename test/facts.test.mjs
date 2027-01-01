import assert from "node:assert/strict";
import test from "node:test";

import { filterFacts } from "../src/rules/facts.mjs";

const FALLBACK = Object.freeze({ facts: "", incomplete: true, restoration: "unknown" });

function payload(fields) {
  return JSON.stringify(fields);
}

test("passes clean technical observations for both specialist roles", () => {
  const facts =
    "Bei 1.284 Aufrufen lag das 95. Perzentil bei 842 ms; ab 16 parallelen Aufrufen traten Timeouts im Connection Pool auf. Sample window: 60 minutes, 3 missing values.";

  assert.deepEqual(filterFacts(payload({ facts, incomplete: false }), "log-analyst"), {
    facts,
    incomplete: false,
    restoration: "none",
  });
  assert.deepEqual(
    filterFacts(payload({ facts, incomplete: true, restoration: "pending" }), "live-tester"),
    { facts, incomplete: true, restoration: "pending" },
  );
});

test("keeps clean sentences and drops realistic leak sentences without losing restoration", () => {
  const clean = "The p95 latency stayed at 842 ms over 1284 calls.";
  const lines = [
    `${clean} Path channels/synthetic-user/clip-synthetic.mp4 failed.`,
    "2027-01-01T10:11:12 ERROR service.api: failure for media 7312345678901234567",
    "Windows path C:\\data\\synthetic\\clip.mp4 failed.",
    'User @synthetic_user viewed titled "A Very Private Synthetic Sunset Title" today.',
    "Secret password=SYNTHETIC-SECRET-99 expired.",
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
    payload({ facts: lines.join("\n"), incomplete: false, restoration: "restored" }),
    "live-tester",
  );

  assert.equal(result.facts, clean);
  assert.equal(result.incomplete, true);
  assert.equal(result.restoration, "restored");
  for (const marker of [
    "synthetic-user",
    "clip-synthetic",
    "7312345678901234567",
    "SYNTHETIC-SECRET-99",
    "SYNTHETIC-PAYLOAD",
    "SYNTHETICDATA",
    "SYNTHETIC-PASS",
    "report-synthetic",
    "synthetic.user@example.com",
    "SYNTHETIC-DOM",
    "A Very Private Synthetic Sunset Title",
    "synthetic_user",
    "privater synthetischer Sonnentitel",
    "SYNTHETIC-DE-PASS",
    "synthetic-channel",
  ]) {
    assert.ok(!JSON.stringify(result).includes(marker), `marker leaked: ${marker}`);
  }
});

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
    [payload({ facts: "x".repeat(70_000), incomplete: false, restoration: "restored" }), "live-tester"],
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

test("unexpected fields void the facts but keep a valid restoration value separate", () => {
  const withExtra = filterFacts(
    payload({
      facts: "p95 was 842 ms.",
      incomplete: false,
      restoration: "pending",
      rawLog: "SYNTHETIC-RAW-LINE",
    }),
    "live-tester",
  );
  assert.deepEqual(withExtra, { facts: "", incomplete: true, restoration: "pending" });

  const withProto = filterFacts(
    '{"facts":"p95 was 842 ms.","incomplete":false,"restoration":"none","__proto__":{"x":1}}',
    "live-tester",
  );
  assert.deepEqual(withProto, { facts: "", incomplete: true, restoration: "none" });
});

test("type violations stay in their own channel", () => {
  const clean = "p95 was 842 ms over 1284 calls.";

  assert.deepEqual(
    filterFacts(payload({ facts: 123, incomplete: false, restoration: "restored" }), "live-tester"),
    { facts: "", incomplete: true, restoration: "restored" },
  );
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: "yes", restoration: "none" }), "live-tester"),
    { facts: clean, incomplete: true, restoration: "none" },
  );
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: false, restoration: "done" }), "live-tester"),
    { facts: clean, incomplete: true, restoration: "unknown" },
  );
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: false }), "live-tester"),
    { facts: clean, incomplete: true, restoration: "unknown" },
  );
  // The log analyst performs no restoration workflow, so a supplied status is ignored.
  assert.deepEqual(
    filterFacts(payload({ facts: clean, incomplete: false, restoration: "restored" }), "log-analyst"),
    { facts: clean, incomplete: true, restoration: "none" },
  );
});

test("does not flag ordinary technical wording", () => {
  const facts =
    "The HTTP/1.1 sample (n=1284) showed api_read_p95 at 842 ms and read/write share errors and/or timeouts; the Node.js runtime stayed stable.";
  assert.deepEqual(filterFacts(payload({ facts, incomplete: false, restoration: "none" }), "live-tester"), {
    facts,
    incomplete: false,
    restoration: "none",
  });
});

test("preserves an explicitly complete empty report", () => {
  assert.deepEqual(
    filterFacts(payload({ facts: "", incomplete: false, restoration: "none" }), "live-tester"),
    { facts: "", incomplete: false, restoration: "none" },
  );
});
