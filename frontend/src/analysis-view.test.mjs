import assert from "node:assert/strict";
import test from "node:test";
import { completeAnalysis, reviewDraft, setReviewDraft } from "./analysis-view.mjs";

const first = { analysis_id: "capture-a", filename: "A.csv" };
const second = { analysis_id: "capture-b", filename: "B.csv" };
const third = { analysis_id: "capture-c", filename: "C.csv" };
const initial = { viewed: first, latest: first, drafts: {} };
const incident = "incident-000012";
const draft = { disposition: "needs_review", note: "Compare the second window.", page: 1, submissionId: "retry-key" };

test("a newer completion preserves the viewed analysis and its retryable incident draft", () => {
  const editing = setReviewDraft(initial, first, incident, draft);
  const completed = completeAnalysis(editing, second, false);
  assert.equal(completed.viewed, first);
  assert.equal(completed.latest, second);
  assert.deepEqual(reviewDraft(completed, first.analysis_id, incident), draft);

  const selected = { ...completed, viewed: second };
  const another = completeAnalysis(selected, third, true);
  assert.equal(another.viewed, third);
  assert.equal(another.drafts[first.analysis_id].capture, first);
  assert.deepEqual(reviewDraft(another, first.analysis_id, incident), draft);
  assert.deepEqual(reviewDraft(another, third.analysis_id, incident), { disposition: "", note: "" });
});

test("the capture tab follows new jobs only when the last result is selected and has no draft", () => {
  assert.equal(completeAnalysis(initial, second, true).viewed, second);
  const pinned = completeAnalysis(initial, second, false);
  assert.equal(completeAnalysis(pinned, third, true).viewed, first);
  const editing = setReviewDraft(initial, first, incident, draft);
  assert.equal(completeAnalysis(editing, second, true).viewed, first);
  const saved = setReviewDraft(editing, first, incident, { disposition: "", note: "" });
  assert.deepEqual(saved.drafts, {});
  assert.equal(completeAnalysis(saved, second, true).viewed, second);
});
