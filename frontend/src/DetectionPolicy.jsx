import { GitCompareArrows, ShieldCheck } from "lucide-react";
import "./DetectionPolicy.css";

const counts = new Intl.NumberFormat();
const rates = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 3 });

function count(value) {
  return Number.isFinite(value) ? counts.format(value) : "Unavailable";
}

function rate(value) {
  if (!Number.isFinite(value)) return "Unavailable";
  return value > 0 && value < 0.00001 ? `<${rates.format(0.00001)}` : rates.format(value);
}

function intervalText(interval) {
  return interval?.length === 2 && interval.every(Number.isFinite)
    ? `95% interval ${rate(interval[0])}–${rate(interval[1])}`
    : null;
}

function Rate({ label, value, interval, numerator, denominator, missing }) {
  const range = intervalText(interval);
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        <strong>{rate(value)}</strong>
        {denominator > 0 && <small>{count(numerator)} of {count(denominator)}</small>}
        {range && <small>{range}</small>}
        {!Number.isFinite(value) && missing && <small>{missing}</small>}
      </dd>
    </div>
  );
}

function SignalProvenance({ definition, artifact }) {
  const { conditions, threshold_source: source, calibration, parameters } = definition;
  if (!source && !conditions?.length && !artifact && !calibration && !parameters) return null;

  return (
    <details className="policy-signal-provenance">
      <summary>Threshold provenance</summary>
      <dl>
        {source && <div><dt>Threshold source</dt><dd>{source}</dd></div>}
        {conditions?.length > 0 && (
          <div>
            <dt>Conditions</dt>
            <dd>
              <ul>
                {conditions.map(({ metric, operator, value, unit }) => (
                  <li key={`${metric}-${operator}`}>{metric} <code>{operator} {String(value)}</code> {unit}</li>
                ))}
              </ul>
            </dd>
          </div>
        )}
        {artifact?.filename && <div><dt>Artifact</dt><dd>{artifact.filename}</dd></div>}
        {artifact?.sha256 && <div><dt>Artifact SHA-256</dt><dd><code>{artifact.sha256}</code></dd></div>}
        {Number.isFinite(parameters?.estimator_offset) && (
          <div><dt>Estimator offset</dt><dd><code>{parameters.estimator_offset}</code></dd></div>
        )}
        {Number.isFinite(parameters?.benign_port_diversity_quantile) && (
          <div><dt>Benign port-diversity quantile</dt><dd>{rate(parameters.benign_port_diversity_quantile)}</dd></div>
        )}
        {calibration?.capture && <div><dt>Development calibration capture</dt><dd>{calibration.capture}</dd></div>}
        {Number.isFinite(calibration?.target_false_positive_rate) && (
          <div><dt>Calibration target false-alert rate</dt><dd>{rate(calibration.target_false_positive_rate)}</dd></div>
        )}
        {Number.isFinite(calibration?.observed_false_positive_rate) && (
          <div><dt>Observed calibration false-alert rate</dt><dd>{rate(calibration.observed_false_positive_rate)}</dd></div>
        )}
        {Number.isFinite(calibration?.observed_attack_recall) && (
          <div><dt>Observed calibration attack recall</dt><dd>{rate(calibration.observed_attack_recall)}</dd></div>
        )}
      </dl>
    </details>
  );
}

function SignalCard({ signalKey, definition, metrics, artifact }) {
  const [[trueNegative, falsePositive], [falseNegative, truePositive]] = metrics?.confusion_matrix ?? [[null, null], [null, null]];
  const scored = metrics?.evaluated_rows > 0;
  const heading = `policy-${signalKey}-title`;

  return (
    <article className="policy-signal-card" aria-labelledby={heading}>
      <header>
        <h3 id={heading}>{definition.label}</h3>
        <span>{definition.kind === "rule" ? "Behavioral rule" : "Model"}</span>
      </header>
      <p className="policy-threshold">{definition.enabled ? definition.threshold_summary : "Signal unavailable"}</p>
      {definition.applies_to && <p className="policy-scope">{definition.applies_to}</p>}
      <dl className="policy-denominators">
        <div><dt>Eligible flows</dt><dd>{count(metrics?.eligible_rows)}</dd></div>
        <div><dt>Eligible flows flagged</dt><dd>{count(metrics?.flagged_rows)}</dd></div>
        <div><dt>Labeled flows evaluated</dt><dd>{count(metrics?.evaluated_rows)}</dd></div>
      </dl>
      <dl className="policy-rates">
        <Rate label="Attack recall" value={metrics?.attack_recall} interval={metrics?.attack_recall_interval_95}
          numerator={truePositive} denominator={scored ? truePositive + falseNegative : null}
          missing={scored ? "No evaluated attack flows" : null} />
        <Rate label="Benign false-alert rate" value={metrics?.benign_false_positive_rate}
          interval={metrics?.benign_false_positive_rate_interval_95} numerator={falsePositive}
          denominator={scored ? falsePositive + trueNegative : null}
          missing={scored ? "No evaluated benign flows" : null} />
      </dl>
      <SignalProvenance definition={definition} artifact={definition.artifact ?? artifact} />
    </article>
  );
}

function DisagreementCard({ pair, definitions, onInspectDisagreement }) {
  const left = definitions[pair.left]?.label ?? pair.left;
  const right = definitions[pair.right]?.label ?? pair.right;
  const interval = intervalText(pair.interval_95);
  const compareEvidence = pair.disagreement_rows > 0 && onInspectDisagreement &&
    pair.left === "random_forest" && pair.right === "binary_classifier";

  return (
    <article className="policy-disagreement-card">
      <h4>{left} / {right}</h4>
      {pair.compared_rows > 0 ? (
        <>
          <p className="policy-disagreement-rate"><strong>{rate(pair.rate)}</strong> disagreement</p>
          <p className="policy-scope">
            {count(pair.disagreement_rows)} of {count(pair.compared_rows)} flows with both decisions
            {interval && <span>{interval}</span>}
          </p>
          <dl className="policy-disagreement-counts">
            <div><dt>{left} only</dt><dd>{count(pair.left_only)}</dd></div>
            <div><dt>{right} only</dt><dd>{count(pair.right_only)}</dd></div>
            <div><dt>Both flagged</dt><dd>{count(pair.both_flagged)}</dd></div>
            <div><dt>Neither flagged</dt><dd>{count(pair.neither_flagged)}</dd></div>
          </dl>
          {compareEvidence && (
            <button className="export-csv-btn" type="button" onClick={onInspectDisagreement}>Inspect disagreement flows</button>
          )}
        </>
      ) : (
        <p className="policy-scope">No flows with both decisions.</p>
      )}
    </article>
  );
}

export default function DetectionPolicy({ results, onInspectDisagreement }) {
  const policy = results?.detection_policy;
  if (!policy?.signals) return null;

  const evaluation = policy.evaluation;
  const artifacts = results.analysis_manifest?.detector?.models;
  return (
    <section className="forensics-card detection-policy" aria-labelledby="detection-policy-title">
      <header className="detector-policy-heading">
        <span className="policy-heading-icon"><ShieldCheck size={21} aria-hidden="true" /></span>
        <div>
          <h2 id="detection-policy-title">Detection policy</h2>
          <p>{results.filename}</p>
        </div>
      </header>
      <dl className="policy-identity">
        <div><dt>Policy version</dt><dd><code>{policy.version}</code></dd></div>
        <div><dt>Policy SHA-256</dt><dd><code>{policy.sha256}</code></dd></div>
      </dl>
      {evaluation && <p className="policy-evaluation-note">
        {evaluation.labeled_flows > 0
          ? `${count(evaluation.labeled_flows)} of ${count(evaluation.total_flows)} flows have labels. Each signal is scored on labeled flows with sufficient data for its decision.`
          : "This capture has no ground-truth labels. Recall and false-alert rates require labels. Disagreement uses flows with decisions from both models."}
      </p>}
      <div className="policy-signal-grid">
        {Object.entries(policy.signals).map(([signalKey, definition]) => (
          <SignalCard key={signalKey} signalKey={signalKey} definition={definition}
            metrics={evaluation?.signals?.[signalKey]} artifact={artifacts?.[signalKey]} />
        ))}
      </div>
      {evaluation?.disagreements?.length > 0 && (
        <section className="policy-disagreements" aria-labelledby="policy-disagreements-title">
          <h3 id="policy-disagreements-title"><GitCompareArrows size={17} aria-hidden="true" /> Model decisions that disagree</h3>
          <div className="policy-disagreement-grid">
            {evaluation.disagreements.map((pair) => (
              <DisagreementCard key={`${pair.left}-${pair.right}`} pair={pair} definitions={policy.signals}
                onInspectDisagreement={onInspectDisagreement} />
            ))}
          </div>
        </section>
      )}
      <p className="policy-interval-note">Wilson intervals describe uncertainty within this capture. Related flows can make these intervals optimistic.</p>
    </section>
  );
}
