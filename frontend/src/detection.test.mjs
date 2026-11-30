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

test("the qualified primary controls the capture verdict and exposes scoring coverage", () => {
  const capture = {
    class_counts: { BENIGN: 2, PortScan: 1 },
    model_generalized_attack_count: 1,
    anomaly_count: 1,
    flagged_flow_count: 0,
    model_serving: { primary_decision_source: "qualified_candidate", primary: { eligible_rows: 3, unscored_rows: 0, alert_rows: 0 } },
  };
  const complete = summarizeDetection(capture);
  assert.equal(complete.verdict.title, "No primary alerts reported");
  assert.deepEqual(complete.primary, { alerts: 0, eligible: 3, unscored: 0 });
  assert.equal(complete.known, 1);
  assert.match(summarizeDetection({ ...capture, source_burst_flow_count: 1 }).verdict.title, /Behavioral signals/);

  const partial = { ...capture, model_serving: { ...capture.model_serving, primary: { eligible_rows: 2, unscored_rows: 1, alert_rows: 0 } } };
  assert.match(summarizeDetection(partial).verdict.title, /coverage is incomplete/);
  partial.model_serving.primary.alert_rows = 1;
  assert.match(summarizeDetection(partial).verdict.title, /Primary detector flagged/);
});

test("the primary signal filter selects only explicit alerts", () => {
  const observed = [true, false, null, undefined];
  assert.deepEqual(observed.map((value) => matchesSignal({ is_primary_model_alert: value }, "primary")), [true, false, false, false]);
});
