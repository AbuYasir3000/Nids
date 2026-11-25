import { useEffect, useRef, useState } from "react";
import { ArrowRight, ClipboardList, Layers, Network } from "lucide-react";
import { FlowTable, PageControls, RequestState } from "./FlowEvidence.jsx";
import FlowInspector from "./FlowInspector.jsx";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./IncidentWorkspace.css";

const INCIDENT_PAGE_SIZE = 10;
const FLOW_PAGE_SIZE = 20;
const REVIEW_PAGE_SIZE = 5;
const MAX_NOTE_LENGTH = 1000;
const UTC_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  second: "2-digit", hourCycle: "h23", timeZone: "UTC",
});
const REVIEW_OPTIONS = [
  ["confirmed", "Confirmed"],
  ["false_positive", "False positive"],
  ["needs_review", "Needs review"],
];
const STATUS_LABELS = { unreviewed: "Unreviewed", ...Object.fromEntries(REVIEW_OPTIONS) };
const SIGNAL_LABELS = {
  known: "Known attack class",
  binary: "Binary attack signal",
  anomaly: "Statistical anomaly",
  source: "Source burst",
  multiport: "Multiport activity",
  target: "Target flood",
};

function UtcTime({ value }) {
  if (!value || !Number.isFinite(Date.parse(value))) return <span>Time unavailable</span>;
  return <time dateTime={value}>{UTC_FORMAT.format(new Date(value))} UTC</time>;
}

function ReviewStatus({ status = "unreviewed" }) {
  return <span className="incident-status" data-disposition={status}>{STATUS_LABELS[status] ?? STATUS_LABELS.unreviewed}</span>;
}

function IncidentList({ request, selectedId, onSelect, page, onPageChange }) {
  const incidents = request.data?.incidents ?? [];
  return (
    <section className="forensics-card incident-list" aria-labelledby="incident-list-title">
      <div className="incident-section-heading">
        <h2 id="incident-list-title">Review queue</h2>
        {request.data && <span>{request.data.total.toLocaleString()} incidents</span>}
      </div>
      <RequestState request={request} label="incidents" />
      {request.data && incidents.length === 0 && <p className="evidence-message">No incidents were found in this capture.</p>}
      {incidents.length > 0 && (
        <>
          <ol className="incident-items">
            {incidents.map((incident) => (
              <li key={incident.incident_id}>
                <button type="button" className="incident-item" data-cursor="inspect"
                  aria-pressed={selectedId === incident.incident_id} aria-controls="incident-detail"
                  onClick={() => onSelect(incident.incident_id)}>
                  <span className="incident-item-heading"><strong>{incident.title}</strong><ArrowRight size={15} aria-hidden="true" /></span>
                  <span className="incident-item-time"><UtcTime value={incident.first_seen} /></span>
                  <span className="incident-item-caption">
                    <span>{incident.flow_count.toLocaleString()} {incident.flow_count === 1 ? "flow" : "flows"}</span>
                    <ReviewStatus status={incident.review_status} />
                  </span>
                </button>
              </li>
            ))}
          </ol>
          <PageControls label="incident" noun="incidents" page={page} pageSize={INCIDENT_PAGE_SIZE}
            total={request.data.total} onChange={onPageChange} />
        </>
      )}
    </section>
  );
}

function RelatedEvents({ events, links, proof, proofNumber, onInspectSharedFlow }) {
  if (!events?.length) return null;
  return (
    <section className="incident-related-events" aria-labelledby="incident-events-title">
      <h3 id="incident-events-title">Behavioral events</h3>
      <ul>
        {events.map((event) => (
          <li key={event.event_id}>
            <details>
              <summary>
                <strong>{event.classification ?? (event.kind === "target" ? "Target window" : "Source window")}</strong>
                <span><code>{event.event_id}</code> · <code>{event.source_ip ?? event.destination_ip}</code> · <UtcTime value={event.window_start} /></span>
              </summary>
              <p>{event.flow_count.toLocaleString()} related {event.flow_count === 1 ? "flow" : "flows"}</p>
              {event.reasons?.length > 0 && <ul>{event.reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul>}
              {Number.isFinite(event.unanswered_share) && <p>{(event.unanswered_share * 100).toFixed(1)}% unanswered flows</p>}
            </details>
          </li>
        ))}
      </ul>
      {links?.length > 0 && (
        <div className="incident-event-links">
          <h4>Shared flow evidence</h4>
          <ul>
            {links.map((link) => (
              <li key={`${link.source_event_id}-${link.target_event_id}`}>
                <span><code>{link.source_event_id}</code> and <code>{link.target_event_id}</code> share {link.shared_flow_count.toLocaleString()} {link.shared_flow_count === 1 ? "flow" : "flows"}.</span>
                <button type="button" className="inspect-flow-btn" data-cursor="inspect"
                  onClick={() => onInspectSharedFlow(link.example_flow_number)}>Inspect shared flow {link.example_flow_number.toLocaleString()}</button>
              </li>
            ))}
          </ul>
          {proofNumber != null && <RequestState request={proof} label="shared flow" />}
          {proof.data?.rows.length === 0 && <p className="evidence-message">The shared flow is unavailable.</p>}
        </div>
      )}
    </section>
  );
}

function ReviewForm({ url, getAuthHeaders, draft, onDraftChange, onSaved }) {
  const { disposition, note, submissionId } = draft;
  const [feedback, setFeedback] = useState(null);
  const [saving, setSaving] = useState(false);
  const inFlight = useRef(null);

  useEffect(() => () => inFlight.current?.abort(), []);

  function edit(nextDisposition, nextNote) {
    onDraftChange({
      disposition: nextDisposition,
      note: nextNote,
      submissionId: nextDisposition === disposition && nextNote.trim() === note.trim() ? submissionId : undefined,
    });
  }

  async function submit(event) {
    event.preventDefault();
    if (!disposition || inFlight.current) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setSaving(true);
    setFeedback(null);
    try {
      const id = submissionId ?? crypto.randomUUID();
      if (!submissionId) onDraftChange({ disposition, note, submissionId: id });
      const response = await fetch(url, {
        method: "POST",
        headers: { ...getAuthHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ disposition, note: note.trim(), submission_id: id }),
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        if (response.status === 409 && !controller.signal.aborted) onDraftChange({ disposition, note });
        throw new Error(typeof data?.detail === "string" ? data.detail : "The review could not be saved. Try again.");
      }
      if (data?.submission_id !== id) throw new Error("The service returned an unreadable review. Try again.");
      if (controller.signal.aborted) return;
      onDraftChange({ disposition: "", note: "" });
      setFeedback({ message: "Review saved." });
      onSaved();
    } catch (error) {
      if (!controller.signal.aborted) {
        setFeedback({
          error: true,
          message: error.name === "TimeoutError" || error instanceof TypeError
            ? "The review service did not respond. Try again." : error.message,
        });
      }
    } finally {
      inFlight.current = null;
      if (!controller.signal.aborted) setSaving(false);
    }
  }

  return (
    <form className="incident-review-form" onSubmit={submit}>
      <label>Review outcome
        <select className="forensics-filter-select" required disabled={saving} value={disposition} onChange={(event) => edit(event.target.value, note)}>
          <option value="" disabled>Choose an outcome</option>
          {REVIEW_OPTIONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </label>
      <label>Review note <span className="incident-muted">(optional)</span>
        <textarea maxLength={MAX_NOTE_LENGTH} rows={3} disabled={saving} value={note} onChange={(event) => edit(disposition, event.target.value)} />
      </label>
      <div className="incident-review-actions">
        <button type="submit" className="export-csv-btn" disabled={!disposition || saving}>{saving ? "Saving review…" : "Save review"}</button>
        <span className="incident-muted">{note.length.toLocaleString()} / {MAX_NOTE_LENGTH.toLocaleString()}</span>
      </div>
      {feedback && <p className="evidence-message" role={feedback.error ? "alert" : "status"}>{feedback.message}</p>}
    </form>
  );
}

function ReviewHistory({ incident, page, onPageChange }) {
  if (!incident?.reviews) return null;
  return (
    <div className="incident-history">
      <h4>Review history</h4>
      {incident.reviews.length === 0 && <p className="incident-muted">No reviews recorded yet.</p>}
      {incident.reviews.length > 0 && (
        <>
          <ol>
            {incident.reviews.map((review) => (
              <li key={review.sequence ?? review.submission_id}>
                <div><ReviewStatus status={review.disposition} /><UtcTime value={review.created_at} /></div>
                {review.note && <p>{review.note}</p>}
              </li>
            ))}
          </ol>
          {incident.review_total > REVIEW_PAGE_SIZE && <PageControls label="review" noun="reviews" page={page}
            pageSize={REVIEW_PAGE_SIZE} total={incident.review_total} onChange={onPageChange} />}
        </>
      )}
    </div>
  );
}

function IncidentDetail({ summary, results, apiBase, getAuthHeaders, draft, onDraftChange, onReviewSaved }) {
  const [flowPage, setFlowPage] = useState(0);
  const [reviewPage, setReviewPage] = useState(0);
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [proofNumber, setProofNumber] = useState(null);
  const resource = `incidents/${encodeURIComponent(summary.incident_id)}`;
  const detail = useEvidencePage(analysisPath(apiBase, results, resource, {
    review_limit: REVIEW_PAGE_SIZE,
    review_offset: reviewPage * REVIEW_PAGE_SIZE,
  }), getAuthHeaders, true);
  const flows = useEvidencePage(analysisPath(apiBase, results, `${resource}/flows`, {
    limit: FLOW_PAGE_SIZE,
    offset: flowPage * FLOW_PAGE_SIZE,
  }), getAuthHeaders);
  const proof = useEvidencePage(proofNumber == null ? null : analysisPath(apiBase, results, `${resource}/flows`, {
    flow_number: proofNumber, limit: 1,
  }), getAuthHeaders);
  const incident = detail.data ?? summary;
  const inspectedFlow = selectedFlow ?? proof.data?.rows[0];
  const canReview = Boolean(results.job_id && getAuthHeaders?.().Authorization);
  const signalCounts = Object.entries(incident.signals ?? {}).filter(([, value]) => value > 0);

  return (
    <section id="incident-detail" tabIndex={-1} className="forensics-card incident-detail" aria-labelledby="incident-detail-title">
      <header className="incident-section-heading">
        <div><p className="evidence-eyebrow">{incident.incident_id}</p><h2 id="incident-detail-title">{incident.title}</h2></div>
        <ReviewStatus status={incident.review_status} />
      </header>
      <dl className="incident-facts">
        <div><dt>First observed</dt><dd><UtcTime value={incident.first_seen} /></dd></div>
        <div><dt>Last observed</dt><dd><UtcTime value={incident.last_seen} /></dd></div>
        {incident.source_ip && <div><dt>Source</dt><dd><code>{incident.source_ip}</code></dd></div>}
        {incident.destination_ip && <div><dt>Destination</dt><dd><code>{incident.destination_ip}</code></dd></div>}
      </dl>
      <section className="incident-reasons" aria-labelledby="incident-reasons-title">
        <h3 id="incident-reasons-title"><Network size={17} aria-hidden="true" /> Why these flows were grouped</h3>
        <ul>{(incident.reasons ?? []).map((reason, index) => <li key={index}>{reason}</li>)}</ul>
        {signalCounts.length > 0 && (
          <dl className="incident-signals" aria-label="Flagged flows by signal">
            {signalCounts.map(([key, value]) => <div key={key}><dt>{SIGNAL_LABELS[key] ?? key}</dt><dd>{value.toLocaleString()}</dd></div>)}
          </dl>
        )}
      </section>
      <RelatedEvents events={incident.events} links={incident.event_links} proof={proof} proofNumber={proofNumber}
        onInspectSharedFlow={setProofNumber} />
      <section className="incident-flow-evidence" aria-labelledby="incident-flows-title">
        <h3 id="incident-flows-title"><Layers size={17} aria-hidden="true" /> Flow evidence</h3>
        <RequestState request={flows} label="incident flows" />
        {flows.data && <>
          <FlowTable rows={flows.data.rows} start={flowPage * FLOW_PAGE_SIZE} fullCapture onInspect={setSelectedFlow} />
          <PageControls label="incident evidence" noun="linked flows" page={flowPage} pageSize={FLOW_PAGE_SIZE}
            total={flows.data.total} onChange={setFlowPage} />
        </>}
      </section>
      <section className="incident-feedback" aria-labelledby="incident-feedback-title">
        <h3 id="incident-feedback-title"><ClipboardList size={17} aria-hidden="true" /> Analyst feedback</h3>
        {canReview ? (
          <ReviewForm url={analysisPath(apiBase, results, `${resource}/feedback`)} getAuthHeaders={getAuthHeaders}
            draft={draft} onDraftChange={onDraftChange}
            onSaved={() => {
              setReviewPage(0);
              detail.retry();
              onReviewSaved();
            }} />
        ) : <p className="incident-muted">Run this capture from Captures to record feedback in a private analysis.</p>}
        <RequestState request={detail} label="review history" />
        <ReviewHistory incident={detail.data} page={reviewPage} onPageChange={setReviewPage} />
      </section>
      {inspectedFlow && <FlowInspector flow={inspectedFlow} provenance={results.evidence_summary?.provenance}
        onClose={() => { setSelectedFlow(null); setProofNumber(null); }} />}
    </section>
  );
}

function CaptureIncidents({ results, apiBase, getAuthHeaders, initialReview, getReviewDraft, onReviewDraftChange }) {
  const [page, setPage] = useState(initialReview?.page ?? 0);
  const [selection, setSelection] = useState(initialReview?.incidentId ?? null);
  const summary = results.evidence_summary.incidents;
  const list = useEvidencePage(analysisPath(apiBase, results, "incidents", {
    limit: INCIDENT_PAGE_SIZE,
    offset: page * INCIDENT_PAGE_SIZE,
  }), getAuthHeaders, true);
  const incidents = list.data?.incidents ?? [];
  const selected = incidents.find(({ incident_id }) => incident_id === selection) ?? incidents[0];

  function selectIncident(incidentId) {
    setSelection(incidentId);
    requestAnimationFrame(() => document.getElementById("incident-detail")?.focus());
  }

  return (
    <div className="incident-workspace panel-enter">
      <section className="forensics-card incident-brief" aria-labelledby="incident-capture-title">
        <div><h2 id="incident-capture-title">{results.filename}</h2><p>Correlated incidents and analyst reviews</p></div>
        <dl aria-label="Correlation summary">
          <div><dt>Incidents</dt><dd>{summary.total.toLocaleString()}</dd></div>
          <div><dt>Linked flows</dt><dd>{summary.flow_count.toLocaleString()}</dd></div>
        </dl>
      </section>
      <div className="incident-workspace-body">
        <IncidentList request={list} selectedId={selected?.incident_id} onSelect={selectIncident} page={page}
          onPageChange={(next) => { setPage(next); setSelection(null); }} />
        {selected && <IncidentDetail key={selected.incident_id} summary={selected} results={results} apiBase={apiBase}
          getAuthHeaders={getAuthHeaders} draft={getReviewDraft(selected.incident_id)}
          onDraftChange={(draft) => onReviewDraftChange(selected.incident_id, { ...draft, page })} onReviewSaved={list.retry} />}
      </div>
    </div>
  );
}

export default function IncidentWorkspace({ results, apiBase = "", getAuthHeaders, onChooseCapture, initialReview, getReviewDraft, onReviewDraftChange }) {
  if (results?.analysis_id && results.evidence_summary?.incidents) {
    return <CaptureIncidents key={results.analysis_id} results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders}
      initialReview={initialReview} getReviewDraft={getReviewDraft} onReviewDraftChange={onReviewDraftChange} />;
  }
  return (
    <section className="forensics-card evidence-empty">
      <h2 className="chart-card-title">{results ? "Incident evidence unavailable" : "No capture analyzed yet"}</h2>
      <p className="chart-card-subtitle">{results ? "Run the capture again to group flows into incidents." : "Analyze a capture to group related flows and record reviews."}</p>
      <button className="export-csv-btn" type="button" data-cursor="scan" onClick={onChooseCapture}>Go to captures</button>
    </section>
  );
}
