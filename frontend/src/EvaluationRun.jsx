import { ArrowDownToLine } from "lucide-react";
import "./EvaluationRun.css";

const SIGNALS = [
  ["random_forest", "Random Forest", "Non-benign class predictions"],
  ["binary_classifier", "Binary classifier", "Scores above the saved threshold"],
  ["isolation_forest", "Isolation Forest", "Statistical outlier flags"],
];

const THRESHOLDS = [
  ["binary_classifier", "Binary alert score", "percent"],
  ["isolation_forest_offset", "Isolation Forest score offset"],
  ["source_burst_flows_per_minute", "Source burst flows per minute"],
  ["multiport_unique_ports", "Unique ports per source minute"],
  ["target_flood_flows_per_minute", "Target flood flows per minute"],
  ["target_flood_unanswered_share", "Target flood unanswered share", "percent"],
  ["target_flood_max_forward_packets", "Target flood maximum forward packets"],
];

const number = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 8 });
const percent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 3 });

function formatRate(value) {
  if (!Number.isFinite(value)) return "Unavailable";
  if (value > 0 && value < 0.00001) return `<${percent.format(0.00001)}`;
  if (value < 1 && value > 0.99999) return `>${percent.format(0.99999)}`;
  return percent.format(value);
}

function downloadEvaluation(results) {
  const report = {
    schema_version: 1,
    analysis_id: results.analysis_id,
    filename: results.filename,
    total_flows: results.total_flows,
    analysis_manifest: results.analysis_manifest ?? null,
    detection_policy: results.detection_policy ?? null,
    evaluation_summary: results.evaluation_summary ?? null,
    capture_model_comparison: results.capture_model_comparison ?? null,
    model_monitoring: results.model_monitoring ?? null,
    evaluation: results.evaluation ?? null,
    generalization_evaluation: results.generalization_evaluation ?? null,
  };
  const blob = new Blob([`${JSON.stringify(report, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const analysisId = results.analysis_id?.slice(0, 8);
  link.href = url;
  link.download = analysisId ? `netra-evaluation-${analysisId}.json` : "netra-evaluation.json";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Rate({ label, value, interval, missing }) {
  const available = Number.isFinite(value);
  const hasInterval = interval?.length === 2 && interval.every(Number.isFinite);
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        <strong className={available ? undefined : "evaluation-rate-unavailable"}>{formatRate(value)}</strong>
        {hasInterval && <small>95% interval {formatRate(interval[0])}–{formatRate(interval[1])}</small>}
        {!available && missing && <small>{missing}</small>}
      </dd>
    </div>
  );
}

function SignalEvaluation({ title, description, metrics }) {
  const available = metrics != null && metrics.available !== false;
  const scored = available && metrics.evaluated_rows > 0;
  const [[trueNegative, falsePositive], [falseNegative, truePositive]] = scored
    ? metrics.confusion_matrix : [[0, 0], [0, 0]];
  return (
    <article className="evaluation-signal">
      <header>
        <h3>{title}</h3>
        <p>{description}</p>
      </header>
      {scored ? (
        <>
          <p className="evaluation-scored">{number.format(metrics.evaluated_rows)} scored flows</p>
          <dl className="evaluation-rates">
            <Rate label="Attack recall" value={metrics.attack_recall}
              interval={metrics.attack_recall_interval_95} missing="No scored attack flows" />
            <Rate label="Benign false-alarm rate" value={metrics.benign_false_positive_rate}
              interval={metrics.benign_false_positive_rate_interval_95} missing="No scored benign flows" />
            <Rate label="Attack precision" value={metrics.attack_precision} missing="No alert flags" />
          </dl>
          <dl className="evaluation-counts">
            <div><dt>Attacks flagged</dt><dd>{number.format(truePositive)}</dd></div>
            <div><dt>Benign flows flagged</dt><dd>{number.format(falsePositive)}</dd></div>
            <div><dt>Attacks missed</dt><dd>{number.format(falseNegative)}</dd></div>
            <div><dt>Benign flows cleared</dt><dd>{number.format(trueNegative)}</dd></div>
          </dl>
        </>
      ) : (
        <p className="evaluation-scored">{available ? "No labeled flows with a decision" : "Decisions unavailable"}</p>
      )}
    </article>
  );
}

function AnalysisManifest({ manifest }) {
  const { capture, detector, schema_version: schemaVersion } = manifest;
  const models = SIGNALS.filter(([key]) => detector?.models?.[key]);
  const thresholds = THRESHOLDS.filter(([key]) => Number.isFinite(detector?.thresholds?.[key]));
  const extractor = detector?.extractor;

  return (
    <details className="evaluation-manifest">
      <summary>Run provenance</summary>
      <div className="evaluation-manifest-body">
        <dl className="evaluation-manifest-list">
          {capture?.format && <div><dt>Input format</dt><dd>{capture.format.toUpperCase()}</dd></div>}
          {capture?.sha256 && <div><dt>Capture SHA-256</dt><dd><code>{capture.sha256}</code></dd></div>}
          {extractor?.name && (
            <div><dt>Flow extractor</dt><dd>{extractor.name} {extractor.version ?? ""}
              {extractor.adapter_version != null && ` · Adapter ${extractor.adapter_version}`}</dd></div>
          )}
          {schemaVersion != null && <div><dt>Manifest version</dt><dd>{schemaVersion}</dd></div>}
        </dl>
        <div className="evaluation-artifacts">
          <h3>Model fingerprints</h3>
          {models.length > 0 ? (
            <dl className="evaluation-manifest-list">
              {models.map(([key, title]) => {
                const model = detector.models[key];
                return (
                  <div key={key}>
                    <dt>{title}</dt>
                    <dd>{model.filename}{Number.isFinite(model.feature_count) && ` · ${number.format(model.feature_count)} features`}</dd>
                    {model.sha256 && <dd><span>Artifact SHA-256</span><code>{model.sha256}</code></dd>}
                    {model.feature_schema_sha256 && <dd><span>Feature schema SHA-256</span><code>{model.feature_schema_sha256}</code></dd>}
                  </div>
                );
              })}
            </dl>
          ) : <p>Model fingerprints unavailable</p>}
        </div>
        {thresholds.length > 0 && (
          <div className="evaluation-artifacts">
            <h3>Decision thresholds</h3>
            <dl className="evaluation-thresholds">
              {thresholds.map(([key, label, unit]) => (
                <div key={key}><dt>{label}</dt><dd>
                  {unit === "percent" ? formatRate(detector.thresholds[key]) : number.format(detector.thresholds[key])}
                </dd></div>
              ))}
            </dl>
          </div>
        )}
      </div>
    </details>
  );
}

export default function EvaluationRun({ results }) {
  const manifest = results?.analysis_manifest;
  const summary = results?.evaluation_summary;
  if (!summary && !manifest) return null;

  const labels = summary?.ground_truth;
  const hasLabels = labels?.labeled_rows > 0;
  return (
    <section className="forensics-card evaluation-run" aria-labelledby="evaluation-run-title">
      <header className="evaluation-run-heading">
        <div>
          <h2 id="evaluation-run-title">{hasLabels ? "Detector comparison" : "Evaluation run"}</h2>
          <p>{results.filename}</p>
        </div>
        <button className="export-csv-btn" type="button" onClick={() => downloadEvaluation(results)}>
          <ArrowDownToLine size={15} aria-hidden="true" /> Download evaluation JSON
        </button>
      </header>
      {labels && (
        <dl className="evaluation-label-coverage">
          <div><dt>Labeled flows</dt><dd>{number.format(labels.labeled_rows)} of {number.format(labels.total_rows)}</dd></div>
          <div><dt>Benign labels</dt><dd>{number.format(labels.benign_rows)}</dd></div>
          <div><dt>Attack labels</dt><dd>{number.format(labels.attack_rows)}</dd></div>
          <div><dt>Unlabeled flows</dt><dd>{number.format(labels.unlabeled_rows)}</dd></div>
        </dl>
      )}
      {hasLabels && (
        <>
          <p className="evaluation-label-note">These scores use the primary detection pipeline and the labels supplied in this capture.</p>
          <div className="evaluation-signal-grid">
            {SIGNALS.map(([key, title, description]) => (
              <SignalEvaluation key={key} title={title} description={description} metrics={summary.signals?.[key]} />
            ))}
          </div>
          <p className="evaluation-interval-note">
            Wilson intervals estimate uncertainty across flows in this capture. Related flows can make these estimates optimistic.
          </p>
        </>
      )}
      {manifest && <AnalysisManifest manifest={manifest} />}
    </section>
  );
}
