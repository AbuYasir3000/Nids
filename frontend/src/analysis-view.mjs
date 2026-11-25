const emptyReview = { disposition: "", note: "" };

function hasDraft(state, capture) {
  return Boolean(capture && state.drafts[capture.analysis_id]);
}

export function completeAnalysis(state, result, followLatest) {
  const pinned = state.viewed && state.viewed.analysis_id !== state.latest?.analysis_id;
  const replace = !state.viewed || (followLatest && !pinned && !hasDraft(state, state.viewed));
  return { ...state, latest: result, viewed: replace ? result : state.viewed };
}

export function reviewDraft(state, analysisId, incidentId) {
  return state.drafts[analysisId]?.reviews[incidentId] ?? emptyReview;
}

export function setReviewDraft(state, capture, incidentId, draft) {
  const analysisId = capture.analysis_id;
  const drafts = { ...state.drafts };
  const reviews = { ...drafts[analysisId]?.reviews };
  if (draft.disposition || draft.note) reviews[incidentId] = draft;
  else delete reviews[incidentId];
  if (Object.keys(reviews).length) drafts[analysisId] = { capture, reviews };
  else delete drafts[analysisId];
  return { ...state, drafts };
}
