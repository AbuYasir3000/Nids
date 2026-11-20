/**
 * NetraIDS — Hybrid AI Network Intrusion Detection System
 * Enterprise-grade Security Operations & Research Console
 *
 * Modules:
 *  1. Detection Console: Live Ingestion & 1-Click Benchmark Attacks
 *  2. Model Performance & Evaluation: Academic Confusion Matrix & Classification Report
 *  3. 3-Layer Hybrid Architecture: Visual Architecture & Heuristic Breakdown
 *  4. Real-Time Stream Simulator: Live Packet Ingestion & Throughput Telemetry
 *  5. Flow Forensics & Explainability: Feature Attribution & Deep Flow Inspector
 */

import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart2,
  CheckCircle2,
  Cpu,
  Download,
  Eye,
  FileText,
  Filter,
  Flame,
  Globe,
  Layers,
  Lock,
  Moon,
  Network,
  Play,
  Radio,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Square,
  Sun,
  Terminal,
  Upload,
  X,
  Zap,
} from "lucide-react";
import {
  AreaChart, Area,
  BarChart, Bar,
  XAxis, YAxis,
  Tooltip, CartesianGrid,
  PieChart, Pie, Cell,
  ResponsiveContainer,
} from "recharts";
import "./App.css";

const APP_NAME = "NetraIDS";
const API_URL = "http://127.0.0.1:8000";
const VERSION = "v2.1.0";

const CHART_TOOLTIP_STYLE = {
  background: "var(--surface)",
  border: "1px solid var(--border-md)",
  borderRadius: 8,
  color: "var(--text)",
  fontSize: 12,
  fontFamily: "var(--mono)",
  boxShadow: "0 8px 24px rgba(0,0,0,0.3)",
};

const AXIS_STYLE = {
  fontSize: 11,
  fill: "var(--text-4)",
  fontFamily: "var(--mono)",
};

/* ─────────────────────────── HOOKS ─────────────────────────── */

function useClock() {
  const [time, setTime] = useState(() => new Date().toLocaleTimeString("en-GB", { hour12: false }));
  useEffect(() => {
    const id = setInterval(() => setTime(new Date().toLocaleTimeString("en-GB", { hour12: false })), 1000);
    return () => clearInterval(id);
  }, []);
  return time;
}

function useCountUp(target, duration = 1000) {
  const [value, setValue] = useState(0);
  const rafRef = useRef(null);
  useEffect(() => {
    if (!target || Number.isNaN(target)) { setValue(0); return; }
    cancelAnimationFrame(rafRef.current);
    const start = performance.now();
    const tick = (now) => {
      const p = Math.min((now - start) / duration, 1);
      setValue(Math.round(target * (1 - Math.pow(1 - p, 3))));
      if (p < 1) rafRef.current = requestAnimationFrame(tick);
    };
    rafRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafRef.current);
  }, [target, duration]);
  return value;
}

function getInitialTheme() {
  try {
    const saved = localStorage.getItem("netra-theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch { /* storage unavailable */ }
  return "dark";
}

/* ─────────────────────────── COMPONENT: KPI CARD ─────────────────────────── */

function KpiCard({ title, rawValue, subtitle, tone, icon: Icon }) {
  const count = useCountUp(rawValue ?? 0);
  return (
    <div className={`kpi-card ${tone || ""}`}>
      <div className="kpi-top-row">
        <span className="kpi-title">{title}</span>
        {Icon && <span className="kpi-icon-pill"><Icon size={14} /></span>}
      </div>
      <div className="kpi-value-number">{count.toLocaleString()}</div>
      <div className="kpi-subtext">{subtitle}</div>
    </div>
  );
}

/* ─────────────────────────── MAIN APPLICATION ─────────────────────────── */

export default function App() {
  const [theme, setTheme] = useState(getInitialTheme);
  const [activeTab, setActiveTab] = useState("console"); // console | evaluation | architecture | simulator | forensics
  const [apiStatus, setApiStatus] = useState("checking"); // online | offline | checking
  const [apiLatency, setApiLatency] = useState(null);
  const [samples, setSamples] = useState([]);
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState(null);
  const [activeBenchmarkName, setActiveBenchmarkName] = useState(null);
  const [selectedFlow, setSelectedFlow] = useState(null);

  // Forensics filters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterType, setFilterType] = useState("all");

  // Simulator state
  const [simRunning, setSimRunning] = useState(false);
  const [simTelemetry, setSimTelemetry] = useState({ throughput_mbps: 0, packets_per_second: 0, active_connections: 0 });
  const [simThroughputHistory, setSimThroughputHistory] = useState([]);
  const [simFlows, setSimFlows] = useState([]);

  const fileInputRef = useRef(null);
  const clock = useClock();

  // Apply theme class
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("netra-theme", theme); } catch { /* ignore */ }
  }, [theme]);

  // Ping API & fetch latency
  const checkApi = useCallback(async () => {
    const t0 = performance.now();
    try {
      const res = await fetch(`${API_URL}/health`, { signal: AbortSignal.timeout(3000) });
      const lat = Math.round(performance.now() - t0);
      if (res.ok) {
        setApiStatus("online");
        setApiLatency(lat);
      } else {
        setApiStatus("offline");
      }
    } catch {
      setApiStatus("offline");
      setApiLatency(null);
    }
  }, []);

  // Fetch samples list on mount
  useEffect(() => {
    checkApi();
    const id = setInterval(checkApi, 8000);
    fetch(`${API_URL}/samples`)
      .then(r => r.json())
      .then(data => { if (Array.isArray(data)) setSamples(data); })
      .catch(() => {});
    return () => clearInterval(id);
  }, [checkApi]);

  // Live Stream Simulator loop
  useEffect(() => {
    if (!simRunning) return;
    const fetchStream = async () => {
      try {
        const res = await fetch(`${API_URL}/simulate-stream`);
        if (!res.ok) return;
        const data = await res.json();
        setSimTelemetry({
          throughput_mbps: data.throughput_mbps,
          packets_per_second: data.packets_per_second,
          active_connections: data.active_connections,
        });
        const nowStr = new Date().toLocaleTimeString("en-GB", { hour12: false });
        setSimThroughputHistory(prev => [...prev.slice(-14), { time: nowStr, mbps: data.throughput_mbps }]);
        setSimFlows(prev => [...(data.flows || []), ...prev].slice(0, 50));
      } catch { /* stream tick failed */ }
    };
    fetchStream();
    const interval = setInterval(fetchStream, 1600);
    return () => clearInterval(interval);
  }, [simRunning]);

  // Derived analysis metrics
  const totalFlows = results?.total_flows ?? 0;
  const anomalyCount = results?.anomaly_count ?? 0;
  const flaggedFlowCount = results?.flagged_flow_count ?? 0;
  const classCounts = results?.class_counts ?? {};
  const previewRows = results?.results ?? [];
  const evaluation = results?.evaluation;
  const behavioralFindings = results?.behavioral_findings ?? {};
  const targetFloodCount = results?.target_flood_flow_count ?? 0;
  const sourceBurstCount = results?.source_burst_flow_count ?? 0;

  // Attack count
  const attackCount = useMemo(() => {
    return Object.entries(classCounts)
      .filter(([k]) => k.toUpperCase() !== "BENIGN")
      .reduce((acc, [, v]) => acc + v, 0);
  }, [classCounts]);

  const benignCount = classCounts["BENIGN"] ?? Math.max(0, totalFlows - attackCount);

  // Verdict tone
  const verdictTone = useMemo(() => {
    if (!results) return "ok";
    if (attackCount > 0 || targetFloodCount > 0) return "danger";
    if (anomalyCount > 0 || sourceBurstCount > 0) return "warn";
    return "ok";
  }, [results, attackCount, targetFloodCount, anomalyCount, sourceBurstCount]);

  // Bar chart data
  const barChartData = useMemo(() => {
    return Object.entries(classCounts)
      .filter(([name]) => name.toUpperCase() !== "BENIGN")
      .map(([name, count]) => ({
        name: name.length > 15 ? name.slice(0, 14) + "…" : name,
        count,
      }))
      .sort((a, b) => b.count - a.count);
  }, [classCounts]);

  // Pie chart data
  const pieChartData = useMemo(() => {
    if (!results) return [];
    return [
      { name: "Benign", value: benignCount },
      { name: "Malicious", value: attackCount },
    ];
  }, [results, benignCount, attackCount]);

  // Handle uploaded file analysis
  const handleAnalyzeUpload = async () => {
    if (!file || busy) return;
    setBusy(true);
    setError(null);
    setActiveBenchmarkName(file.name);
    const form = new FormData();
    form.append("file", file);
    try {
      const res = await fetch(`${API_URL}/analyze`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.detail || `HTTP ${res.status}`);
      setResults(data);
      setActiveTab("console");
    } catch (err) {
      setError(err.message || "Failed to analyze capture.");
    } finally {
      setBusy(false);
    }
  };

  // Handle 1-click sample benchmark
  const handleRunSampleBenchmark = async (sampleId, sampleName) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    setActiveBenchmarkName(sampleName);
    try {
      const res = await fetch(`${API_URL}/analyze-sample/${sampleId}`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.detail || `HTTP ${res.status}`);
      setResults(data);
      setActiveTab("console");
    } catch (err) {
      setError(err.message || "Failed to analyze sample capture.");
    } finally {
      setBusy(false);
    }
  };

  // Export results CSV
  const handleExportCSV = () => {
    if (!results?.download_url) return;
    const link = document.createElement("a");
    link.href = `${API_URL}${results.download_url}`;
    link.download = `netra_detection_${results.analysis_id || "report"}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // Filtered forensics rows
  const filteredForensicsRows = useMemo(() => {
    let list = previewRows;
    if (filterType === "attack") {
      list = list.filter(r => String(r.predicted_class || r.predicted_label || "").toUpperCase() !== "BENIGN");
    } else if (filterType === "anomaly") {
      list = list.filter(r => r.is_anomaly === true || r.is_anomaly === "True");
    } else if (filterType === "behavioral") {
      list = list.filter(r => r.is_source_burst_alert || r.is_high_rate_multiport_activity);
    }
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      list = list.filter(r => Object.values(r).some(v => String(v ?? "").toLowerCase().includes(q)));
    }
    return list;
  }, [previewRows, filterType, searchQuery]);

  return (
    <div>
      {/* ── TOPBAR NAVIGATION ── */}
      <header className="topbar">
        <div className="brand-section">
          <div className="brand-logo-badge">
            <Eye size={20} />
          </div>
          <div>
            <div className="brand-title">
              {APP_NAME}
              <span className="brand-tag">HYBRID NIDS</span>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="nav-tabs">
          <button
            className={`tab-btn ${activeTab === "console" ? "active" : ""}`}
            onClick={() => setActiveTab("console")}
          >
            <Shield size={14} /> Detection Console
          </button>
          <button
            className={`tab-btn ${activeTab === "evaluation" ? "active" : ""}`}
            onClick={() => setActiveTab("evaluation")}
          >
            <BarChart2 size={14} /> Model Evaluation
          </button>
          <button
            className={`tab-btn ${activeTab === "architecture" ? "active" : ""}`}
            onClick={() => setActiveTab("architecture")}
          >
            <Layers size={14} /> 3-Layer Architecture
          </button>
          <button
            className={`tab-btn ${activeTab === "simulator" ? "active" : ""}`}
            onClick={() => setActiveTab("simulator")}
          >
            <Radio size={14} /> Stream Simulator
          </button>
          <button
            className={`tab-btn ${activeTab === "forensics" ? "active" : ""}`}
            onClick={() => setActiveTab("forensics")}
          >
            <Search size={14} /> Flow Forensics
          </button>
        </nav>

        {/* Right Status Meta */}
        <div className="topbar-right">
          <button
            className={`api-status-pill ${apiStatus}`}
            onClick={checkApi}
            title="Click to re-ping API"
          >
            <span className="status-dot-pulse" />
            API {apiStatus.toUpperCase()} {apiLatency ? `(${apiLatency}ms)` : ""}
          </button>

          <span className="live-clock">{clock}</span>

          <button
            className="theme-toggle-btn"
            onClick={() => setTheme(t => t === "dark" ? "light" : "dark")}
            aria-label="Toggle dark/light mode"
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
        </div>
      </header>

      {/* ── APP BODY ── */}
      <main className="app-container">

        {/* Hero banner */}
        <div className="hero-header-card">
          <div className="hero-glow-blob" />
          <h1 className="hero-headline">
            Autonomous <span className="hero-gradient-text">Hybrid Threat Detection</span> Engine
          </h1>
          <p className="hero-subtitle">
            Combines multi-class Random Forest for known signatures, unsupervised Isolation Forest
            for zero-day anomalies, and minute-window behavioural entropy analysis to detect complex
            distributed DDoS and PortScan reconnaissance in real time.
          </p>
        </div>

        {/* ── 1. DETECTION CONSOLE TAB ── */}
        {activeTab === "console" && (
          <div>
            {/* Pre-packaged Benchmark Samples Strip */}
            <div className="benchmarks-strip">
              <div className="benchmarks-strip-header">
                <span className="benchmarks-title">
                  <Flame size={16} color="var(--accent)" />
                  One-Click Benchmark PCAP Demonstrations (Viva & Defense Ready)
                </span>
                <span className="benchmarks-note">
                  Click any benchmark capture to immediately run the full feature extraction and detection pipeline:
                </span>
              </div>
              <div className="samples-button-row">
                {samples.map(s => (
                  <button
                    key={s.id}
                    className="sample-card-btn"
                    onClick={() => handleRunSampleBenchmark(s.id, s.name)}
                    disabled={busy}
                  >
                    <div className="sample-btn-top">
                      <span className="sample-btn-name">{s.name}</span>
                      <span className={`sample-btn-tag ${
                        s.expected_verdict.includes("Critical") ? "danger"
                        : s.expected_verdict.includes("Elevated") ? "warn"
                        : "ok"
                      }`}>
                        {s.attack_type}
                      </span>
                    </div>
                    <span className="sample-btn-desc">{s.description}</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Custom File Upload & Launch Row */}
            <div className="upload-grid-row">
              <label
                className={`dropzone-box ${file ? "has-file" : ""}`}
                onDragOver={e => e.preventDefault()}
                onDrop={e => { e.preventDefault(); if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,.pcap,.pcapng"
                  onChange={e => { if (e.target.files[0]) setFile(e.target.files[0]); }}
                />
                <div className="dropzone-icon-circle">
                  <Upload size={24} />
                </div>
                <div className="dropzone-title">
                  {file ? file.name : "Upload Custom Network Capture (CSV or PCAP)"}
                </div>
                <div className="dropzone-subtitle">
                  {file
                    ? `${(file.size / 1024).toFixed(1)} KB · Ready to ingest`
                    : "Drag and drop or click to browse · Supports CIC-IDS flow CSVs or raw .pcap"}
                </div>
                {file && (
                  <span className="file-selected-badge">
                    <FileText size={12} /> {file.name}
                  </span>
                )}
              </label>

              <div className="upload-action-card">
                <div className="action-title">Run Live Pipeline</div>
                <div className="action-desc">
                  Extracts 78 flow features, evaluates supervised classifiers, computes Isolation Forest contamination scores, and checks temporal flood heuristics.
                </div>
                <button
                  className="run-detection-btn"
                  onClick={handleAnalyzeUpload}
                  disabled={!file || busy}
                >
                  {busy ? <RefreshCw size={16} className="spin" /> : <Zap size={16} />}
                  {busy ? "Analyzing Capture…" : "Analyze Capture"}
                </button>
              </div>
            </div>

            {/* Error Notification */}
            {error && (
              <div className="threat-verdict-card danger">
                <div className="verdict-left-meta">
                  <div className="verdict-icon-container">
                    <AlertTriangle size={24} />
                  </div>
                  <div>
                    <div className="verdict-heading">Analysis Error</div>
                    <div className="verdict-summary-text">{error}</div>
                  </div>
                </div>
              </div>
            )}

            {/* Verdict Callout */}
            {results && !error && (
              <div className={`threat-verdict-card ${verdictTone}`}>
                <div className="verdict-left-meta">
                  <div className="verdict-icon-container">
                    {verdictTone === "danger" ? <ShieldAlert size={26} /> : verdictTone === "warn" ? <AlertTriangle size={26} /> : <ShieldCheck size={26} />}
                  </div>
                  <div>
                    <div className="verdict-header-row">
                      <span className="verdict-heading">
                        {verdictTone === "danger"
                          ? "Malicious Intrusion Detected"
                          : verdictTone === "warn"
                          ? "Anomalous Traffic Observed"
                          : "Network Clean — No Intrusion Vectors"}
                      </span>
                      <span className="verdict-chip">
                        {verdictTone === "danger" ? "ACTION REQUIRED" : verdictTone === "warn" ? "ELEVATED RISK" : "NORMAL"}
                      </span>
                    </div>
                    <div className="verdict-summary-text">
                      Source: <strong>{activeBenchmarkName || results.filename}</strong> — Analyzed {totalFlows.toLocaleString()} network flows.
                      {attackCount > 0 ? ` Detected ${attackCount.toLocaleString()} known attack flows across active classes.` : ""}
                      {targetFloodCount > 0 ? ` Unanswered target flood heuristic flagged ${targetFloodCount.toLocaleString()} volumetric socket exhaustion flows.` : ""}
                      {anomalyCount > 0 ? ` Isolation Forest identified ${anomalyCount.toLocaleString()} out-of-distribution statistical anomalies.` : ""}
                      {attackCount === 0 && anomalyCount === 0 && targetFloodCount === 0 ? " All packet timings and flow entropy metrics remain within acceptable baseline bounds." : ""}
                    </div>
                  </div>
                </div>

                <button className="export-csv-btn" onClick={handleExportCSV}>
                  <Download size={14} /> Export CSV Report
                </button>
              </div>
            )}

            {/* KPI Cards Grid */}
            {results && (
              <div className="kpi-grid">
                <KpiCard
                  title="Total Ingested Flows"
                  rawValue={totalFlows}
                  subtitle="Processed flows in capture"
                  tone="cyan"
                  icon={Activity}
                />
                <KpiCard
                  title="Flagged Threat Flows"
                  rawValue={attackCount}
                  subtitle={totalFlows > 0 ? `${((attackCount / totalFlows) * 100).toFixed(1)}% of total traffic` : "0%"}
                  tone={attackCount > 0 ? "danger" : "ok"}
                  icon={AlertTriangle}
                />
                <KpiCard
                  title="Statistical Anomalies"
                  rawValue={anomalyCount}
                  subtitle="Isolation Forest outliers"
                  tone={anomalyCount > 0 ? "warn" : undefined}
                  icon={Eye}
                />
                <KpiCard
                  title="Behavioral Rule Alerts"
                  rawValue={targetFloodCount || sourceBurstCount}
                  subtitle="Heuristic minute entropy"
                  tone={targetFloodCount > 0 ? "danger" : sourceBurstCount > 0 ? "warn" : undefined}
                  icon={Network}
                />
                <KpiCard
                  title="Benign Verified Traffic"
                  rawValue={benignCount}
                  subtitle={totalFlows > 0 ? `${((benignCount / totalFlows) * 100).toFixed(1)}% safe traffic` : "100%"}
                  tone="ok"
                  icon={CheckCircle2}
                />
              </div>
            )}

            {/* Charts Section */}
            {results && (
              <div className="charts-two-col">
                {/* Attack Class Breakdown Bar Chart */}
                <div className="chart-card-box">
                  <div className="chart-card-title">Attack Class Distribution</div>
                  <div className="chart-card-subtitle">Identified threat families classified by supervised Random Forest</div>
                  {barChartData.length > 0 ? (
                    <ResponsiveContainer width="100%" height={240}>
                      <BarChart data={barChartData} margin={{ top: 8, right: 16, bottom: 20, left: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                        <XAxis dataKey="name" tick={AXIS_STYLE} />
                        <YAxis tick={AXIS_STYLE} width={45} />
                        <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                        <Bar dataKey="count" fill="var(--accent)" radius={[6, 6, 0, 0]} maxBarSize={48}>
                          {barChartData.map((_, i) => (
                            <Cell key={i} fill={i === 0 ? "var(--danger)" : i === 1 ? "var(--warn)" : "var(--accent)"} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <div style={{ padding: "48px 0", textAlign: "center", color: "var(--text-4)", fontFamily: "var(--mono)" }}>
                      Zero malicious classes detected. 100% of flows were categorized as BENIGN.
                    </div>
                  )}
                </div>

                {/* Donut Chart: Traffic Ratio */}
                <div className="chart-card-box">
                  <div className="chart-card-title">Traffic Composition</div>
                  <div className="chart-card-subtitle">Proportion of verified benign versus flagged malicious packets</div>
                  <ResponsiveContainer width="100%" height={240}>
                    <PieChart>
                      <Pie
                        data={pieChartData}
                        cx="50%"
                        cy="50%"
                        innerRadius="50%"
                        outerRadius="75%"
                        paddingAngle={4}
                        dataKey="value"
                        label={({ name, percent }) => percent > 0.05 ? `${name} ${(percent * 100).toFixed(0)}%` : ""}
                      >
                        <Cell fill="var(--ok)" />
                        <Cell fill="var(--danger)" />
                      </Pie>
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── 2. MODEL EVALUATION & CONFUSION MATRIX TAB ── */}
        {activeTab === "evaluation" && (
          <div>
            {evaluation ? (
              <div>
                {/* Metric Summary Cards */}
                <div className="evaluation-summary-grid">
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Overall Accuracy</div>
                    <div className="eval-metric-val">{(evaluation.accuracy * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Balanced Accuracy</div>
                    <div className="eval-metric-val">{(evaluation.balanced_accuracy * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Macro F1-Score</div>
                    <div className="eval-metric-val">{(evaluation.f1_macro * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Macro Precision</div>
                    <div className="eval-metric-val">{(evaluation.precision_macro * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Macro Recall</div>
                    <div className="eval-metric-val">{(evaluation.recall_macro * 100).toFixed(2)}%</div>
                  </div>
                </div>

                {/* Interactive Confusion Matrix */}
                <div className="confusion-matrix-box">
                  <div className="chart-card-title">Confusion Matrix Heatmap</div>
                  <div className="chart-card-subtitle">
                    Evaluation of predicted versus ground-truth labels across {evaluation.evaluated_rows.toLocaleString()} evaluated flows:
                  </div>

                  <div className="cm-table-wrap">
                    <table className="cm-table">
                      <thead>
                        <tr>
                          <th>Actual \ Predicted</th>
                          {evaluation.classes.map(c => (
                            <th key={c}>{c}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {evaluation.classes.map((actualClass, rowIdx) => (
                          <tr key={actualClass}>
                            <th>{actualClass}</th>
                            {evaluation.classes.map((predClass, colIdx) => {
                              const count = evaluation.confusion_matrix?.[rowIdx]?.[colIdx] ?? 0;
                              const isDiag = rowIdx === colIdx;
                              return (
                                <td
                                  key={predClass}
                                  className={
                                    count === 0 ? "cm-cell-zero"
                                    : isDiag ? "cm-cell-diag"
                                    : "cm-cell-off"
                                  }
                                >
                                  {count.toLocaleString()}
                                </td>
                              );
                            })}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Classification Report Table */}
                {evaluation.classification_report && (
                  <div className="forensics-card" style={{ marginTop: 24 }}>
                    <div className="chart-card-title">Per-Class Classification Report</div>
                    <div className="chart-card-subtitle">Detailed breakdown of Precision, Recall, and F1-Score per attack family:</div>
                    <div className="data-table-wrap" style={{ marginTop: 12 }}>
                      <table className="forensics-table">
                        <thead>
                          <tr>
                            <th>Class Family</th>
                            <th>Precision</th>
                            <th>Recall</th>
                            <th>F1-Score</th>
                            <th>Support (Samples)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {Object.entries(evaluation.classification_report)
                            .filter(([k]) => !["accuracy", "macro avg", "weighted avg"].includes(k))
                            .map(([cls, metrics]) => (
                              <tr key={cls}>
                                <td><strong>{cls}</strong></td>
                                <td>{(metrics.precision * 100).toFixed(2)}%</td>
                                <td>{(metrics.recall * 100).toFixed(2)}%</td>
                                <td>{(metrics["f1-score"] * 100).toFixed(2)}%</td>
                                <td>{metrics.support?.toLocaleString()}</td>
                              </tr>
                            ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="forensics-card" style={{ textAlign: "center", padding: "64px 24px" }}>
                <BarChart2 size={48} color="var(--accent)" style={{ marginBottom: 16 }} />
                <h3 style={{ fontFamily: "var(--sora)", fontSize: 18, marginBottom: 8 }}>
                  No Ground-Truth Evaluation in Current Capture
                </h3>
                <p style={{ color: "var(--text-3)", maxWidth: 600, margin: "0 auto 24px", lineHeight: 1.6 }}>
                  To calculate a rigorous academic Confusion Matrix, Precision, Recall, and F1-Score, the input file must contain an actual <code>Label</code> column (such as the CIC-IDS2017 dataset).
                </p>
                <button
                  className="export-csv-btn"
                  onClick={() => handleRunSampleBenchmark("mixed_scan_and_benign", "Stealth Scan Benchmark")}
                >
                  <Play size={14} /> Run Mixed Attack Benchmark to Inspect Evaluation
                </button>
              </div>
            )}
          </div>
        )}

        {/* ── 3. 3-LAYER HYBRID ARCHITECTURE TAB ── */}
        {activeTab === "architecture" && (
          <div>
            <div className="architecture-layers-grid">
              {/* Layer 1 */}
              <div className="layer-card">
                <span className="layer-num-badge">LAYER 01 · SUPERVISED</span>
                <div className="layer-title">Random Forest Signature Classifier</div>
                <div className="layer-desc">
                  Trained on 78 statistical network flow features from CIC-IDS2017 and UDPLag. Classifies known attack vectors with high precision, including DDoS, PortScan, and Botnet activity.
                </div>
                <div className="layer-specs">
                  <div>Model Type: 100-Tree Random Forest Ensemble</div>
                  <div>Input Features: 78 Numeric Flow Features</div>
                  <div>Inference Latency: ~0.12 ms / flow</div>
                  <div>Class Schema: BENIGN, DDoS, PortScan, UDPLag</div>
                </div>
              </div>

              {/* Layer 2 */}
              <div className="layer-card">
                <span className="layer-num-badge" style={{ color: "var(--cyan)", background: "var(--cyan-bg)" }}>
                  LAYER 02 · UNSUPERVISED
                </span>
                <div className="layer-title">Isolation Forest Anomaly Detector</div>
                <div className="layer-desc">
                  Calibrated exclusively on clean benign network baselines. Calculates tree isolation path lengths to flag novel, out-of-distribution zero-day attacks without requiring pre-existing signatures.
                </div>
                <div className="layer-specs">
                  <div>Estimator: Isolation Forest (Contamination=0.03)</div>
                  <div>Feature Alignment: Robust Scaler Standardized</div>
                  <div>Threshold: Decision function score &lt; 0.0</div>
                  <div>Target: Zero-Day &amp; Novel Infiltration</div>
                </div>
              </div>

              {/* Layer 3 */}
              <div className="layer-card">
                <span className="layer-num-badge" style={{ color: "var(--warn)", background: "var(--warn-bg)" }}>
                  LAYER 03 · HEURISTIC
                </span>
                <div className="layer-title">Temporal Minute-Window Engine</div>
                <div className="layer-desc">
                  Tracks source-minute entropy, destination port diversity, and unanswered flood bursts. Catches distributed volumetric attacks where individual packet features appear completely benign.
                </div>
                <div className="layer-specs">
                  <div>Window: 60-Second Sliding Source Window</div>
                  <div>Port Diversity Cutoff: &gt; 40 Unique Dst Ports</div>
                  <div>Burst Threshold: Dynamic source flow rate</div>
                  <div>Target Flood Rule: Unanswered SYN/UDP flows</div>
                </div>
              </div>
            </div>

            {/* Live Behavioral Findings Details */}
            {behavioralFindings && (
              <div className="forensics-card">
                <div className="chart-card-title">Active Behavioral Analysis Findings</div>
                <div className="chart-card-subtitle">
                  Classification: <strong>{behavioralFindings.classification || "No behavioral signals observed"}</strong>
                </div>

                <div className="kpi-grid" style={{ marginTop: 16 }}>
                  <KpiCard
                    title="Target Flood Flows"
                    rawValue={behavioralFindings.target_flood_flow_count || 0}
                    subtitle="Unanswered flood flows"
                    tone={behavioralFindings.target_flood_flow_count > 0 ? "danger" : "ok"}
                    icon={Flame}
                  />
                  <KpiCard
                    title="High-Rate Multiport Events"
                    rawValue={behavioralFindings.high_rate_multiport_event_count || 0}
                    subtitle="Reconnaissance scan events"
                    tone={behavioralFindings.high_rate_multiport_event_count > 0 ? "warn" : "ok"}
                    icon={Network}
                  />
                  <KpiCard
                    title="Source Burst Events"
                    rawValue={behavioralFindings.source_burst_event_count || 0}
                    subtitle="High volumetric bursts"
                    tone={behavioralFindings.source_burst_event_count > 0 ? "warn" : "ok"}
                    icon={Activity}
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── 4. REAL-TIME STREAM SIMULATOR TAB ── */}
        {activeTab === "simulator" && (
          <div className="simulator-panel">
            <div className="sim-controls-bar">
              <div>
                <div className="chart-card-title">Real-Time Packet Flow Telemetry Simulator</div>
                <div className="chart-card-subtitle">Simulates continuous NIC packet capture ingestion and instantaneous multi-model classification</div>
              </div>
              <div className="sim-btn-group">
                <div className="sim-stat-chips">
                  <div className="sim-chip">
                    <span className="sim-chip-val">{simTelemetry.throughput_mbps} Mbps</span>
                    <span className="sim-chip-label">Bandwidth</span>
                  </div>
                  <div className="sim-chip">
                    <span className="sim-chip-val">{simTelemetry.packets_per_second.toLocaleString()}</span>
                    <span className="sim-chip-label">Packets / Sec</span>
                  </div>
                  <div className="sim-chip">
                    <span className="sim-chip-val">{simTelemetry.active_connections}</span>
                    <span className="sim-chip-label">Connections</span>
                  </div>
                </div>

                <button
                  className={`sim-toggle-btn ${simRunning ? "running" : ""}`}
                  onClick={() => setSimRunning(r => !r)}
                >
                  {simRunning ? <Square size={14} /> : <Play size={14} />}
                  {simRunning ? "Pause Simulation" : "Start Live Simulation"}
                </button>
              </div>
            </div>

            {/* Throughput Area Chart */}
            <div style={{ height: 180, marginBottom: 24 }}>
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={simThroughputHistory} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="simGlow" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--accent)" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="var(--accent)" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="time" tick={AXIS_STYLE} />
                  <YAxis tick={AXIS_STYLE} width={40} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Area type="monotone" dataKey="mbps" stroke="var(--accent)" fillOpacity={1} fill="url(#simGlow)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            {/* Live streaming packet table */}
            <div className="data-table-wrap">
              <table className="live-stream-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Flow ID</th>
                    <th>Source IP</th>
                    <th>Destination Port</th>
                    <th>Protocol</th>
                    <th>Predicted Classification</th>
                    <th>Anomaly</th>
                    <th>Attack Probability</th>
                  </tr>
                </thead>
                <tbody>
                  {simFlows.length > 0 ? (
                    simFlows.slice(0, 16).map((f, i) => (
                      <tr key={f.flow_id || i}>
                        <td>{f.timestamp}</td>
                        <td><code>{f.flow_id}</code></td>
                        <td>{f.source_ip}</td>
                        <td>:{f.destination_port}</td>
                        <td>{f.protocol === 6 ? "TCP" : "UDP"}</td>
                        <td>
                          <span className={`status-badge ${f.predicted_class !== "BENIGN" ? "danger" : "ok"}`}>
                            {f.predicted_class}
                          </span>
                        </td>
                        <td>
                          {f.is_anomaly ? (
                            <span className="status-badge warn">ANOMALY</span>
                          ) : (
                            <span style={{ color: "var(--text-5)" }}>—</span>
                          )}
                        </td>
                        <td>{(f.attack_probability * 100).toFixed(1)}%</td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan="8" style={{ textAlign: "center", padding: "32px 0", color: "var(--text-4)" }}>
                        Click &quot;Start Live Simulation&quot; above to begin streaming synthetic packet flows.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── 5. FLOW FORENSICS & EXPLAINABILITY TAB ── */}
        {activeTab === "forensics" && (
          <div className="forensics-card">
            <div className="chart-card-title">Flow Forensics &amp; Explainability Inspector</div>
            <div className="chart-card-subtitle">
              Inspect individual flow records. Click any row to view its complete 78-dimensional feature vector.
            </div>

            {/* Filter controls */}
            <div className="table-filter-bar">
              <input
                className="forensics-search-input"
                type="search"
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                placeholder="Search by IP, port, classification, or protocol…"
              />
              <select
                className="forensics-filter-select"
                value={filterType}
                onChange={e => setFilterType(e.target.value)}
              >
                <option value="all">All Flow Records</option>
                <option value="attack">Flagged Attacks Only</option>
                <option value="anomaly">Isolation Forest Anomalies</option>
                <option value="behavioral">Behavioral Rule Alerts</option>
              </select>
            </div>

            {/* Results Table */}
            <div className="data-table-wrap">
              <table className="forensics-table">
                <thead>
                  <tr>
                    <th>Flow Classification</th>
                    <th>Anomaly</th>
                    <th>Behavioral Alert</th>
                    <th>Attack Probability</th>
                    <th>Source IP</th>
                    <th>Destination Port</th>
                    <th>Flow Duration</th>
                    <th>Fwd Packets</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredForensicsRows.length > 0 ? (
                    filteredForensicsRows.slice(0, 80).map((row, i) => {
                      const isAttack = String(row.predicted_class || row.predicted_label || "").toUpperCase() !== "BENIGN";
                      return (
                        <tr key={i} onClick={() => setSelectedFlow(row)}>
                          <td>
                            <span className={`status-badge ${isAttack ? "danger" : "ok"}`}>
                              {String(row.predicted_class || row.predicted_label || "BENIGN")}
                            </span>
                          </td>
                          <td>
                            {row.is_anomaly ? (
                              <span className="status-badge warn">ANOMALY</span>
                            ) : (
                              <span className="status-badge ok">CLEAN</span>
                            )}
                          </td>
                          <td>
                            {row.is_source_burst_alert ? (
                              <span className="status-badge danger">SOURCE BURST</span>
                            ) : row.is_high_rate_multiport_activity ? (
                              <span className="status-badge warn">MULTIPORT SCAN</span>
                            ) : (
                              <span style={{ color: "var(--text-5)" }}>None</span>
                            )}
                          </td>
                          <td>
                            {row.generalized_attack_probability != null
                              ? `${(Number(row.generalized_attack_probability) * 100).toFixed(1)}%`
                              : row.rf_attack_prob != null
                              ? `${(Number(row.rf_attack_prob) * 100).toFixed(1)}%`
                              : "—"}
                          </td>
                          <td><code>{row.source_ip || row["Source IP"] || "—"}</code></td>
                          <td>:{row.destination_port || row["Destination Port"] || "—"}</td>
                          <td>{row.flow_duration || row["Flow Duration"] || "—"}</td>
                          <td>{row.total_fwd_packets || row["Total Fwd Packets"] || "—"}</td>
                          <td>
                            <span style={{ color: "var(--accent)", fontSize: 11, fontWeight: 600 }}>
                              Inspect &rarr;
                            </span>
                          </td>
                        </tr>
                      );
                    })
                  ) : (
                    <tr>
                      <td colSpan="9" style={{ textAlign: "center", padding: "40px 0", color: "var(--text-4)" }}>
                        {results ? "No flow records match your search filter." : "Run an analysis or benchmark in the Detection Console to inspect flows."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── FLOW ATTRIBUTES EXPLAINABILITY MODAL ── */}
        {selectedFlow && (
          <div className="modal-overlay" onClick={() => setSelectedFlow(null)}>
            <div className="modal-card" onClick={e => e.stopPropagation()}>
              <div className="modal-header">
                <div>
                  <div className="modal-title">Flow Feature Attribution &amp; Explainability</div>
                  <div style={{ fontSize: 12, color: "var(--text-4)", fontFamily: "var(--mono)", marginTop: 2 }}>
                    Flow: {selectedFlow.flow_identifier || selectedFlow["Flow ID"] || "Unnamed Flow"}
                  </div>
                </div>
                <button className="theme-toggle-btn" onClick={() => setSelectedFlow(null)}>
                  <X size={16} />
                </button>
              </div>

              <div className="modal-body">
                {Object.entries(selectedFlow).map(([key, val]) => (
                  <div key={key} className="modal-feature-item">
                    <span className="feature-key">{key.replace(/_/g, " ")}</span>
                    <span className="feature-val">
                      {val === true ? "True" : val === false ? "False" : String(val ?? "—")}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ── SITE FOOTER ── */}
        <footer className="site-footer">
          <div className="footer-copy">
            &copy; {new Date().getFullYear()} {APP_NAME} {VERSION} · Final Year Engineering Capstone Project
          </div>
          <div className="footer-tags">
            <span className="footer-pill">CIC-IDS2017 Benchmark</span>
            <span className="footer-pill">Random Forest &amp; Isolation Forest</span>
            <span className="footer-pill">Scapy PCAP Streamer</span>
            <span className="footer-pill">FastAPI &amp; Vite</span>
          </div>
        </footer>

      </main>
    </div>
  );
}
