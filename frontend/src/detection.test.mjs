import assert from "node:assert/strict";
import test from "node:test";
import { matchesSignal, summarizeDetection } from "./detection.mjs";

test("a binary-only alert receives a visible review verdict", () => {
  const summary = summarizeDetection({
    class_counts: { BENIGN: 6 },
    model_generalized_attack_count: 2,
    flagged_flow_count: 2,
  });

  assert.equal(summary.known, 0);
  assert.equal(summary.binary, 2);
  assert.equal(summary.flagged, 2);
  assert.equal(summary.verdict.tone, "warn");
  assert.match(summary.verdict.title, /Binary classifier/);
});

test("behavioral evidence raises a review verdict without inflating model flags", () => {
  const summary = summarizeDetection({
    class_counts: { BENIGN: 20 },
    source_burst_flow_count: 5,
    target_flood_flow_count: 10,
    flagged_flow_count: 0,
  });

  assert.equal(summary.sourceBurst, 5);
  assert.equal(summary.targetFlood, 10);
  assert.equal(summary.flagged, 0);
  assert.equal(summary.verdict.tone, "warn");
  assert.equal(matchesSignal({ is_target_flood_activity: true }, "behavioral"), true);
});

test("flow filters distinguish known classes and the binary classifier", () => {
  const flow = { predicted_class: "BENIGN", is_generalized_attack: true };

  assert.equal(matchesSignal(flow, "binary"), true);
  assert.equal(matchesSignal(flow, "known"), false);
  assert.equal(matchesSignal({}, "known"), false);
  assert.equal(matchesSignal({ predicted_class: "PortScan" }, "known"), true);
});
