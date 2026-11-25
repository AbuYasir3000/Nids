import { useEffect, useState } from "react";
import { BarChart3 } from "lucide-react";
import "./ModelBenchmark.css";

const REPORT_URL = `${import.meta.env.BASE_URL}benchmarks/cicids2017-model-comparison-v1.reference.json`;
const MODELS = ["random_forest", "linear_regression", "deep_learning"];
const TICKS = [0, 25, 50, 75, 100];
const formatPercent = new Intl.NumberFormat(undefined, {
  style: "percent", minimumFractionDigits: 2, maximumFractionDigits: 2,
});
const formatCount = new Intl.NumberFormat();

function validRate(value) {
  return Number.isFinite(value) && value >= 0 && value <= 1;
}

function percent(value) {
  return validRate(value) ? formatPercent.format(value) : "Unavailable";
}

function validResult(metrics, rows) {
  return validRate(metrics?.accuracy) && metrics.evaluated_rows === rows;
}

function captureLabel(name) {
  const normalized = name.toLowerCase();
  if (normalized.includes("ddos")) return "DDoS capture";
  if (normalized.includes("portscan")) return "PortScan capture";
  return name;
}

function prepareReport(report) {
  if (report?.schema_version !== 1 || !Number.isInteger(report.train?.rows) || report.train.rows <= 0 ||
      !Number.isInteger(report.test?.rows) || report.test.rows <= 0) {
    throw new Error("Unsupported benchmark report.");
  }

  const models = MODELS.map((id) => ({ id, ...report.models?.[id] }));
  if (!models.every((model) => typeof model.label === "string" && validResult(model.overall, report.test.rows))) {
    throw new Error("The report does not contain all three model results.");
  }

  const captures = Object.keys(models[0].by_capture ?? {}).filter((capture) => {
    const rows = models[0].by_capture[capture]?.evaluated_rows;
    return Number.isInteger(rows) && rows > 0 && models.every((model) => validResult(model.by_capture?.[capture], rows));
  });
  return { ...report, models, captures };
}

function BenchmarkRows({ models, capture }) {
  return (
    <ol className="model-benchmark-rows">
      {models.map((model, index) => {
        const metrics = capture ? model.by_capture[capture] : model.overall;
        const interval = metrics.accuracy_interval_95;
        const showInterval = Array.isArray(interval) && interval.length === 2 && interval.every(validRate);

        return (
          <li className="model-benchmark-row" data-model={model.id} key={model.id}>
            <div className="model-benchmark-row-heading">
              <h3><span aria-hidden="true" />{model.label}</h3>
              <strong>{percent(metrics.accuracy)}</strong>
            </div>
            <div className="model-benchmark-track" aria-hidden="true">
              <span className="model-benchmark-track-fill" style={{
                "--model-accuracy": `${metrics.accuracy * 100}%`,
                "--model-stagger": `${index * 75}ms`,
              }} />
            </div>
            <div className="model-benchmark-row-detail">
              <span>Attack recall <strong>{percent(metrics.attack_recall)}</strong></span>
              {showInterval && <span>95% accuracy interval <strong>{percent(interval[0])}–{percent(interval[1])}</strong></span>}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

export default function ModelBenchmark() {
  const [report, setReport] = useState(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [capture, setCapture] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch(REPORT_URL, { signal: controller.signal });
        if (!response.ok) throw new Error("Benchmark report request failed.");
        const data = prepareReport(await response.json());
        if (!controller.signal.aborted) setReport(data);
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [attempt]);

  const selectedCapture = report?.captures.includes(capture) ? capture : "";
  const rowCount = selectedCapture
    ? report.models[0].by_capture[selectedCapture].evaluated_rows
    : report?.test.rows;

  return (
    <section className="forensics-card model-benchmark" aria-labelledby="model-benchmark-title">
      <header className="model-benchmark-header">
        <div className="model-benchmark-heading">
          <span className="model-benchmark-icon"><BarChart3 size={22} aria-hidden="true" /></span>
          <div>
            <h2 id="model-benchmark-title">Model accuracy benchmark</h2>
            <p>Fixed CIC-IDS2017 sample · Benign versus attack classification on held-out captures</p>
          </div>
        </div>
        {report && <a className="export-csv-btn model-benchmark-download" href={REPORT_URL} download>Download benchmark JSON</a>}
      </header>

      {failed && (
        <div className="model-benchmark-status" role="alert">
          <span>Benchmark results could not load.</span>
          <button type="button" className="export-csv-btn" onClick={() => {
            setFailed(false);
            setAttempt((value) => value + 1);
          }}>Try again</button>
        </div>
      )}
      {!report && !failed && <p className="model-benchmark-status" role="status">Loading benchmark results…</p>}

      {report && (
        <>
          <div className="model-benchmark-toolbar">
            <div className="model-benchmark-filters" role="group" aria-label="Benchmark capture">
              <button type="button" aria-pressed={selectedCapture === ""} onClick={() => setCapture("")}>All held-out flows</button>
              {report.captures.map((name) => (
                <button type="button" key={name} aria-pressed={selectedCapture === name} onClick={() => setCapture(name)}>
                  {captureLabel(name)}
                </button>
              ))}
            </div>
            <p className="model-benchmark-count" aria-live="polite">{formatCount.format(rowCount)} evaluated flows</p>
          </div>

          <figure className="model-benchmark-chart" aria-label="Accuracy comparison on a zero-to-one-hundred percent scale">
            <div className="model-benchmark-axis" aria-hidden="true">
              {TICKS.map((tick) => <span key={tick}>{tick}%</span>)}
            </div>
            <BenchmarkRows models={report.models} capture={selectedCapture} />
            <figcaption>
              All three models use the same {formatCount.format(report.train.rows)} training flows and the same held-out split.
              Accuracy counts all correct predictions. Attack recall shows how many labeled attack flows each model caught.
            </figcaption>
          </figure>
        </>
      )}
    </section>
  );
}
