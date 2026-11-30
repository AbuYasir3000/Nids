import { useEffect, useRef, useState } from "react";
import { GitCompareArrows, History, RefreshCw, ShieldCheck } from "lucide-react";
import useEvidencePage from "./useEvidencePage.js";

const REQUEST_TIMEOUT = 30_000;
const utcDate = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
const decisionSources = { legacy: "Existing detector", qualified_candidate: "Qualified candidate" };
const actions = {
  shadow: "Updated shadow candidate",
  select_shadow: "Selected shadow candidate",
  clear_shadow: "Cleared shadow candidate",
  promote: "Promoted shadow candidate",
  rollback: "Rolled back primary model",
};

function count(value) {
  return Number.isFinite(value) ? value.toLocaleString() : "Unavailable";
}

function label(value) {
  return String(value).replaceAll("_", " ");
}

function utcTime(value) {
  const timestamp = new Date(value);
  return value && Number.isFinite(timestamp.getTime()) ? `${utcDate.format(timestamp)} UTC` : "Time unavailable";
}

function Candidate({ model, empty }) {
  if (!model) return <span className="lifecycle-muted">{empty}</span>;
  return (
    <span className="lifecycle-artifact">
      <strong>{model.candidate_id}</strong>
      {model.sha256 && <code aria-label="SHA-256 fingerprint">{model.sha256}</code>}
      {Number.isFinite(model.cutoff) && (
        <small className="lifecycle-muted">Alert cutoff <code>{model.comparison} {String(model.cutoff)}</code></small>
      )}
      {model.feature_contract_version && <small className="lifecycle-muted">Feature contract {model.feature_contract_version}</small>}
      {model.score_kind && <small className="lifecycle-muted">Score type {label(model.score_kind)}</small>}
    </span>
  );
}

function ServingRoles({ configuration, capture = false }) {
  return (
    <dl className="lifecycle-roles">
      <div><dt>Primary detector</dt><dd><Candidate model={configuration?.active} empty="Existing detector" /></dd></div>
      <div><dt>Shadow candidate</dt><dd><Candidate model={configuration?.shadow} empty="None selected" /></dd></div>
      {!capture && (
        <div><dt>Rollback target</dt><dd>
          <Candidate model={configuration?.previous_active} empty={configuration?.can_rollback ? "Existing detector" : "None available"} />
        </dd></div>
      )}
    </dl>
  );
}

function qualificationFor(registry, candidate) {
  return candidate?.qualification ?? registry.qualification;
}

function canPromoteCandidate(registry, candidate) {
  return Boolean(candidate && registry.qualification?.eligible === true && qualificationFor(registry, candidate)?.eligible === true);
}

function ServingQualification({ configuration }) {
  const qualification = configuration.qualification;
  const candidates = configuration.candidates ?? [];
  return (
    <div className="serving-qualification">
      <div className="lifecycle-heading">
        <h3>Promotion qualification</h3>
        <span className={`status-badge ${qualification?.eligible ? "ok" : "warn"}`}>
          {qualification?.eligible ? "Eligible for promotion" : "Pending qualification"}
        </span>
      </div>
      {qualification?.reason && <p className="lifecycle-muted">{qualification.reason}</p>}
      {candidates.length ? (
        <ul className="serving-candidates">
          {candidates.map((candidate) => {
            const candidateQualification = qualificationFor(configuration, candidate);
            return (
              <li key={candidate.candidate_id}>
                <Candidate model={candidate} />
                <p className="serving-candidate-status">{canPromoteCandidate(configuration, candidate) ? "Promotion eligible" : "Promotion pending"}</p>
                {candidateQualification?.reason && candidateQualification.reason !== qualification?.reason && (
                  <p className="lifecycle-muted">{candidateQualification.reason}</p>
                )}
              </li>
            );
          })}
        </ul>
      ) : <p className="lifecycle-muted">No serving candidates are installed.</p>}
    </div>
  );
}

function ScoringSummary({ title, summary, shadow = false }) {
  if (!summary) return null;
  const metrics = [
    ["Eligible flows", summary.eligible_rows], ["Unscored flows", summary.unscored_rows], ["Alert flows", summary.alert_rows],
  ];
  if (shadow) metrics.push(
    ["Disagreements", summary.disagreement_rows], ["Primary-only alerts", summary.active_only_alerts],
    ["Shadow-only alerts", summary.shadow_only_alerts],
  );
  const reasons = Object.entries(summary.unscored_reasons ?? {});
  return (
    <div className="serving-score-summary">
      <h4>{title}</h4>
      <dl className="lifecycle-metrics">
        {metrics.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{count(value)}</dd></div>)}
      </dl>
      {!!reasons.length && (
        <details className="lifecycle-details">
          <summary>Unscored flow reasons</summary>
          <dl className="serving-reasons">
            {reasons.map(([reason, rows]) => <div key={reason}><dt>{label(reason)}</dt><dd>{count(rows)}</dd></div>)}
          </dl>
        </details>
      )}
    </div>
  );
}

function CaptureServing({ results }) {
  const report = results?.model_serving;
  return (
    <section className="lifecycle-shadow-comparison" aria-labelledby="serving-capture-title">
      <div className="lifecycle-heading">
        <h3 id="serving-capture-title"><GitCompareArrows size={16} aria-hidden="true" /> Capture serving evidence</h3>
        {report && <span className="lifecycle-meta">Recorded revision {count(report.revision)}</span>}
      </div>
      {!report ? <p className="lifecycle-muted">Run a capture analysis to record its serving configuration and scoring coverage.</p> : (
        <>
          <p className="lifecycle-capture-name">{results.filename} · {count(results.total_flows)} flows</p>
          <ServingRoles configuration={report} capture />
          {report.primary_decision_source && (
            <p className="lifecycle-muted">Decision source <strong>{decisionSources[report.primary_decision_source] ?? label(report.primary_decision_source)}</strong></p>
          )}
          <ScoringSummary title="Primary scoring" summary={report.primary} />
          <ScoringSummary title="Shadow comparison" summary={report.shadow_comparison} shadow />
          {report.shadow_error && <p className="lifecycle-error" role="status">{report.shadow_error}</p>}
        </>
      )}
    </section>
  );
}

function ServingHistory({ history }) {
  return (
    <section className="lifecycle-history" aria-labelledby="serving-history-title">
      <h3 id="serving-history-title"><History size={16} aria-hidden="true" /> Serving change history</h3>
      {history?.length ? (
        <ol>
          {[...history].sort((left, right) => right.revision - left.revision).map((entry) => (
            <li key={entry.revision}>
              <div className="lifecycle-heading">
                <strong>{actions[entry.action] ?? label(entry.action)}</strong>
                <small>Revision {count(entry.revision)} · <time dateTime={entry.changed_at}>{utcTime(entry.changed_at)}</time></small>
              </div>
              <p className="lifecycle-muted">Operator <strong>{entry.actor}</strong></p>
              <p>{entry.reason}</p>
              <details className="lifecycle-details">
                <summary>Serving configuration changes</summary>
                <div className="lifecycle-change">
                  <div><p>Before</p><ServingRoles configuration={entry.before} /></div>
                  <div><p>After</p><ServingRoles configuration={entry.after} /></div>
                </div>
              </details>
            </li>
          ))}
        </ol>
      ) : <p className="lifecycle-muted">No serving changes recorded yet.</p>}
    </section>
  );
}

function ServingControls({ registry, disabled, onChange }) {
  const [action, setAction] = useState("shadow");
  const [selection, setSelection] = useState(null);
  const [actor, setActor] = useState("");
  const [reason, setReason] = useState("");
  const currentShadow = registry.shadow?.candidate_id ?? "";
  const candidates = (registry.candidates ?? []).filter((candidate) => candidate.candidate_id !== registry.active?.candidate_id);
  const validSelection = selection === "" || candidates.some((model) => model.candidate_id === selection);
  const candidateId = validSelection ? selection : currentShadow;
  const candidate = candidates.find((model) => model.candidate_id === candidateId);
  const installedShadow = candidates.find((model) => model.candidate_id === currentShadow);
  const shadowToPromote = registry.shadow && { ...registry.shadow, qualification: registry.shadow.qualification ?? installedShadow?.qualification };
  const canSelect = (candidateId !== currentShadow || Boolean(candidateId && registry.error)) && (!candidateId || Boolean(candidate));
  const canPromote = !registry.error && canPromoteCandidate(registry, shadowToPromote);
  const canRollback = Boolean(registry.can_rollback ?? registry.previous_active);
  const canApply = { shadow: canSelect, promote: canPromote, rollback: canRollback }[action];
  const submitLabel = { shadow: "Save shadow selection", promote: "Promote shadow candidate", rollback: "Roll back primary model" }[action];
  const promotionReason = registry.error ?? qualificationFor(registry, shadowToPromote)?.reason ?? "Qualification is pending.";

  async function submit(event) {
    event.preventDefault();
    if (!canApply || disabled || !actor.trim() || !reason.trim()) return;
    const applied = await onChange(action, {
      expected_revision: registry.revision,
      actor: actor.trim(),
      reason: reason.trim(),
      ...(action === "shadow" && { candidate_id: candidateId || null }),
    });
    if (applied) {
      setSelection(null);
      setReason("");
    }
  }

  return (
    <form className="lifecycle-form" onSubmit={submit}>
      <fieldset disabled={disabled}>
        <label>Serving change
          <select value={action} onChange={(event) => setAction(event.target.value)}>
            <option value="shadow">Select or clear shadow</option>
            <option value="promote">Promote shadow candidate</option>
            <option value="rollback">Roll back primary model</option>
          </select>
        </label>
        {action === "shadow" && (
          <label>Serving candidate
            <select value={candidateId} onChange={(event) => setSelection(event.target.value)}>
              <option value="">No shadow candidate</option>
              {currentShadow && !candidates.some((model) => model.candidate_id === currentShadow) && <option value={currentShadow}>{currentShadow}</option>}
              {candidates.map((model) => (
                <option key={model.candidate_id} value={model.candidate_id}>{model.candidate_id}</option>
              ))}
            </select>
          </label>
        )}
        {action === "promote" && <p className="lifecycle-muted">{canPromote
          ? <>New primary model <strong>{currentShadow}</strong></>
          : currentShadow ? promotionReason : "Select a shadow candidate that qualifies for promotion."}</p>}
        {action === "rollback" && <p className="lifecycle-muted">{canRollback
          ? <>Restore <strong>{registry.previous_active?.candidate_id ?? "the existing detector"}</strong></>
          : "A previous serving configuration is required for rollback."}</p>}
        <label>Operator name
          <input value={actor} onChange={(event) => setActor(event.target.value)} maxLength={120} required />
        </label>
        <label>Reason for serving change
          <textarea rows={3} maxLength={500} value={reason} onChange={(event) => setReason(event.target.value)} required />
        </label>
        <button className="export-csv-btn" type="submit" disabled={!canApply || !actor.trim() || !reason.trim()}>{submitLabel}</button>
      </fieldset>
    </form>
  );
}

export default function QualifiedServingPanel({ apiBase, token, operatorTokenConfigured, results, readResponse }) {
  const url = `${apiBase}/models/serving`;
  const status = useEvidencePage(`${url}/status`, undefined, true);
  const [operator, setOperator] = useState(null);
  const current = operator?.token === token ? operator : null;
  const registry = current?.registry;
  const pending = current?.pending;
  const stale = registry && status.data?.revision > registry.revision;
  const configuration = registry && (!status.data || registry.revision > status.data.revision) ? registry : status.data;
  const tokenConfigured = status.data?.operator_token_required ?? operatorTokenConfigured;
  const activeRequest = useRef(null);

  useEffect(() => () => activeRequest.current?.abort(), [token]);

  async function request(action, payload) {
    if (!token || activeRequest.current) return false;
    const controller = new AbortController();
    activeRequest.current = controller;
    setOperator({ token, registry, pending: action });

    function fetchOperator(path = "", body) {
      return fetch(`${url}${path}`, {
        headers: { "X-Netra-Integration-Token": token, ...(body && { "Content-Type": "application/json" }) },
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(REQUEST_TIMEOUT)]),
        ...(body && { method: "POST", body: JSON.stringify(body) }),
      });
    }

    try {
      const response = await fetchOperator(payload ? `/${action}` : "", payload);
      if (response.status === 409 && payload) {
        const conflict = await response.json().catch(() => null);
        const latest = await readResponse(await fetchOperator());
        if (controller.signal.aborted) return false;
        const detail = typeof conflict?.detail === "string" ? conflict.detail : "The serving change could not be applied.";
        setOperator({ token, registry: latest, error: `${detail} Settings were refreshed.` });
        status.retry();
        return false;
      }
      const next = await readResponse(response);
      if (controller.signal.aborted) return false;
      setOperator({ token, registry: next, message: payload ? `Serving settings saved in revision ${count(next.revision)}.` : null });
      status.retry();
      return true;
    } catch (error) {
      if (!controller.signal.aborted) {
        setOperator({ token, registry, error: error.message || "The serving service did not respond." });
        status.retry();
      }
      return false;
    } finally {
      if (activeRequest.current === controller) activeRequest.current = null;
    }
  }

  return (
    <section className="forensics-card lifecycle-panel" aria-labelledby="serving-title">
      <div className="lifecycle-heading">
        <h2 id="serving-title"><ShieldCheck size={17} aria-hidden="true" /> Qualified model serving</h2>
        <button className="inspect-flow-btn" type="button" disabled={status.loading || Boolean(pending)} onClick={status.retry}>
          <RefreshCw size={14} aria-hidden="true" /> Refresh serving status
        </button>
      </div>
      {status.loading && <p className="lifecycle-muted" role="status">Loading serving status…</p>}
      {status.error && <p className="lifecycle-error" role="alert">Serving status could not be loaded. Refresh serving status to try again.</p>}
      {configuration ? (
        <>
          <p className="lifecycle-meta">Live serving revision {count(configuration.revision)}</p>
          {configuration.error && <p className="lifecycle-error" role="status">{configuration.error}</p>}
          <ServingRoles configuration={configuration} />
          <ServingQualification configuration={configuration} />
        </>
      ) : null}
      {configuration && tokenConfigured !== false && (
        <div className="serving-operator">
          <div className="lifecycle-heading">
            <h3>Serving controls</h3>
            <button className="inspect-flow-btn" type="button" disabled={!token || Boolean(pending)} onClick={() => request("load")}>
              {pending === "load" ? "Loading serving controls…" : registry ? "Refresh serving controls" : "Load serving controls"}
            </button>
          </div>
          {!token && <p className="lifecycle-muted">Enter the operator token above to load serving controls and history.</p>}
          {stale && <p className="lifecycle-message" role="status">The live serving revision changed. Refresh serving controls to apply changes.</p>}
          {pending && pending !== "load" && <p className="lifecycle-muted" role="status">Saving serving settings…</p>}
          {current?.message && <p className="lifecycle-message" role="status">{current.message}</p>}
          {current?.error && <p className="lifecycle-error" role="alert">{current.error}</p>}
          {registry && <>
            <ServingControls registry={stale ? registry : configuration} disabled={Boolean(pending || stale)} onChange={request} />
            <ServingHistory history={registry.history} />
          </>}
        </div>
      )}
      <CaptureServing results={results} />
    </section>
  );
}
