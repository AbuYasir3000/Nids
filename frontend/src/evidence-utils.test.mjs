import assert from "node:assert/strict";
import test from "node:test";
import { matchesSignal } from "./detection.mjs";
import { binaryScore, endpoint, flowLabel, observed } from "./evidence-utils.mjs";

test("zero-valued evidence stays visible while missing observations remain unavailable", () => {
  assert.equal(observed(0), "0");
  assert.equal(observed(null), "Unavailable");
  assert.equal(observed(" "), "Unavailable");
  assert.equal(binaryScore({ binary_classifier_score: 0 }), 0);
  assert.equal(binaryScore({ binary_classifier_score: null }), null);
});

test("the evidence workspace identifies rows and separates IPv6 addresses from ports", () => {
  assert.equal(flowLabel({ flow_number: 501, flow_identifier: "external-id" }), "Flow 501");
  assert.equal(endpoint("2001:db8::8", 443), "[2001:db8::8]:443");
  assert.equal(endpoint(null, 443), "Port 443");
});

test("both model comparison filters exclude flows without a comparable decision", () => {
  assert.equal(matchesSignal({ model_disagreement: false }, "agreement"), true);
  assert.equal(matchesSignal({ model_disagreement: true }, "disagreement"), true);
  assert.equal(matchesSignal({ model_disagreement: null }, "agreement"), false);
  assert.equal(matchesSignal({ model_disagreement: null }, "disagreement"), false);
});
