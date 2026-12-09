import assert from "node:assert/strict";
import test from "node:test";
import { comparisonFilename, falseAlertScale, formatComparisonRate, predictionDistribution } from "./model-comparison.mjs";

test("missing rates remain unavailable and rare alerts stay distinct from zero", () => {
  assert.equal(formatComparisonRate(null), "Unavailable");
  assert.equal(formatComparisonRate(0), "0%");
  assert.notEqual(formatComparisonRate(0.0000003), formatComparisonRate(0));
  assert.match(formatComparisonRate(0.0000003), /^</);
});

test("all false-alert rows share a readable scale based on scored models", () => {
  const row = (rate, status = "scored") => ({ status, metrics: { benign_false_positive_rate: rate } });
  assert.equal(falseAlertScale([row(0.00088), row(0.5, "unavailable")]), 0.001);
  assert.equal(falseAlertScale([row(null), row(0.012)]), 0.05);
  assert.equal(falseAlertScale([row(1)]), 1);
});

test("prediction counts distinguish an observed zero from an unavailable decision", () => {
  assert.deepEqual(predictionDistribution({ attack: 0, benign: 25 }), { attack: 0, benign: 25, attackShare: 0 });
  assert.deepEqual(predictionDistribution({ attack: 0, benign: 0 }), { attack: 0, benign: 0, attackShare: null });
  assert.equal(predictionDistribution({ attack: null, benign: 25 }), null);
  assert.equal(predictionDistribution({ attack: -1, benign: 25 }), null);
});

test("comparison downloads have a path-safe name tied to the displayed population", () => {
  assert.equal(comparisonFilename({ scope: "upload", population: { id: "../A capture" } }), "argus-model-comparison-A-capture.json");
});
