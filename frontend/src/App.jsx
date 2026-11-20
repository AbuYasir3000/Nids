import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  Moon,
  Network,
  RefreshCw,
  Server,
  ShieldCheck,
  Sun,
  Upload,
  Zap,
  Lock,
  Globe,
} from "lucide-react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import "./App.css";

/* ─── Constants ─────────────────────────────────────────────── */
const APP_NAME   = "NetraIDS";
const APP_TAGLINE = "INTRUSION DETECTION SYSTEM";
const API_URL    = "http://127.0.0.1:8000";
const PIE_COLORS = ["var(--surface-4)", "var(--danger)"];
const BAR_BENIGN = "var(--chart-blue)";
const BAR_ATTACK = "var(--danger)";

const TOOLTIP_STYLE = {
  background: "var(--surface-2)",
  border: "1px solid var(--line-strong)",
  borderRadius: 8,
  color: "var(--text)",
  fontSize: 11,
  fontFamily: "var(--mono)",
  boxShadow: "0 8px 24px rgba(0,0,0,0.5)",
};
const AXIS_TICK = { fontSize: 10, fill: "var(--faint)", fontFamily: "monospace" };
const EMPTY_CLASS_COUNTS = Object.freeze({});
const EMPTY_PREVIEW_ROWS = Object.freeze([]);

/* ─── Persist theme ─────────────────────────────────────────── */
function initialTheme() {
  try {
    const s = localStorage.getItem("netra-theme");
    if (s === "light" || s === "dark") return s;
  } catch { /* storage unavailable */ }
  return "dark";
}

/* ─── Animated Canvas Background (cyber-grid + packets) ─────── */
const CORE_RGB = "0,212,255";

function NetworkField({ busy }) {
  const canvasRef = useRef(null);
  const liveRef   = useRef({ busy });

  useEffect(() => { liveRef.current = { busy }; }, [busy]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const dpr    = Math.min(window.devicePixelRatio || 1, 2);
    const nodes  = [];
    let w = 0, h = 0, raf = 0;
    const rand = (a, b) => a + Math.random() * (b - a);

    function resize() {
      const rect = canvas.getBoundingClientRect();
      w = rect.width; h = rect.height;
      canvas.width  = Math.max(1, Math.round(w * dpr));
      canvas.height = Math.max(1, Math.round(h * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      nodes.length = 0;
      const count = Math.round(Math.min(50, Math.max(18, (w * h) / 10000)));
      for (let i = 0; i < count; i++) {
        nodes.push({ x: rand(0, w), y: rand(0, h), vx: rand(-0.1, 0.1), vy: rand(-0.1, 0.1), r: rand(1, 2.2) });
      }
    }

    function draw(time) {
      const { busy: isBusy } = liveRef.current;
      const cx = w * 0.5, cy = h * 0.47;
      ctx.clearRect(0, 0, w, h);

      // Move nodes
      if (!reduce) {
        for (const n of nodes) {
          n.x += n.vx; n.y += n.vy;
          if (n.x < 0 || n.x > w) n.vx *= -1;
          if (n.y < 0 || n.y > h) n.vy *= -1;
        }
      }

      // Connecting lines
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = nodes[i].x - nodes[j].x;
          const dy = nodes[i].y - nodes[j].y;
          const d  = Math.hypot(dx, dy);
          if (d < 110) {
            ctx.strokeStyle = `rgba(0,180,255,${(1 - d / 110) * 0.18})`;
            ctx.lineWidth   = 0.8;
            ctx.beginPath();
            ctx.moveTo(nodes[i].x, nodes[i].y);
            ctx.lineTo(nodes[j].x, nodes[j].y);
            ctx.stroke();
          }
        }
      }

      // Nodes
      for (const n of nodes) {
        ctx.fillStyle = "rgba(0,200,255,0.55)";
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }

      // Pulsing rings around core
      for (let k = 0; k < 3; k++) {
        const phase = ((time / (isBusy ? 800 : 2000) + k / 3) % 1);
        ctx.strokeStyle = `rgba(${CORE_RGB},${(1 - phase) * 0.35})`;
        ctx.lineWidth   = 1.2;
        ctx.beginPath();
        ctx.arc(cx, cy, 28 + phase * 90, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Core glow
      const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, 50);
      glow.addColorStop(0, `rgba(${CORE_RGB},0.5)`);
      glow.addColorStop(1, `rgba(${CORE_RGB},0)`);
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(cx, cy, 50, 0, Math.PI * 2);
      ctx.fill();

      // Core dot
      ctx.fillStyle = `rgb(${CORE_RGB})`;
      ctx.beginPath();
      ctx.arc(cx, cy, 5, 0, Math.PI * 2);
      ctx.fill();

      raf = requestAnimationFrame(draw);
    }

    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    resize();
    raf = requestAnimationFrame(draw);
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, []);

  return <canvas ref={canvasRef} className="hero-canvas" aria-hidden="true" />;
}

/* ─── Ticker Items ───────────────────────────────────────────── */
function useTicker(results) {
  const [items, setItems] = useState([
    { label: "System initialised", tone: "ok",   time: "just now" },
    { label: "Models loaded",      tone: "ok",   time: "just now" },
    { label: "Awaiting capture",   tone: "warn", time: "just now" },
  ]);

  useEffect(() => {
    if (!results) return;
    const attacks = results.summary?.attack_count ?? 0;
    const anomaly = results.summary?.anomaly_count ?? 0;
    const ts      = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    setItems(prev => [
      {
        label: attacks > 0
          ? `${attacks.toLocaleString()} attack flows detected`
          : "Analysis clean — no threats",
        tone: attacks > 0 ? "danger" : "ok",
        time: ts,
      },
      anomaly > 0
        ? { label: `${anomaly} anomalies flagged`, tone: "warn", time: ts }
        : null,
      { label: "Analysis complete", tone: "ok", time: ts },
      ...prev.slice(0, 4),
    ].filter(Boolean));
  }, [results]);

  return items;
}

/* ─── Helpers ────────────────────────────────────────────────── */
const isTrue  = v => v === true || v === "True" || v === 1 || v === "1";
const fmtPct  = (n, t) => (t > 0 ? ((n / t) * 100).toFixed(1) + "%" : "—");

function formatValue(v) {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? "Yes" : "No";
  if (typeof v === "number") {
    if (Number.isNaN(v) || !Number.isFinite(v)) return "—";
    return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(4);
  }
  const s = String(v);
  return s.length > 60 ? s.slice(0, 57) + "…" : s;
}

function apiStatus(url) {
  return fetch(`${url}/health`, { signal: AbortSignal.timeout(3500) })
    .then(r => r.ok)
    .catch(() => false);
}

/* ─── App ────────────────────────────────────────────────────── */
export default function App() {
  const [theme, setTheme]     = useState(initialTheme);
  const [apiUp, setApiUp]     = useState(null);
  const [file, setFile]       = useState(null);
  const [busy, setBusy]       = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError]     = useState(null);
  const [search, setSearch]   = useState("");
  const [filter, setFilter]   = useState("all");
  const fileRef               = useRef(null);
  const ticker                = useTicker(results);

  // Apply theme
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("netra-theme", theme); } catch { /* ignore */ }
  }, [theme]);

  // Poll API health every 8 s
  useEffect(() => {
    let alive = true;
    const check = () => apiStatus(API_URL).then(up => { if (alive) setApiUp(up); });
    check();
    const id = setInterval(check, 8000);
    return () => { alive = false; clearInterval(id); };
  }, []);

  // Derived
  const summary     = results?.summary ?? {};
  const totalFlows  = summary.total_flows ?? 0;
  const attackCount = summary.attack_count ?? 0;
  const anomalyCount= summary.anomaly_count ?? 0;
  const behavCount  = summary.behavioral_alert_count ?? 0;
  const classCounts = summary.predicted_class_counts ?? EMPTY_CLASS_COUNTS;
  const previewRows = results?.preview ?? EMPTY_PREVIEW_ROWS;

  const attackRate  = fmtPct(attackCount, totalFlows);
  const anomalyRate = fmtPct(anomalyCount, totalFlows);

  const verdictTone = attackCount > 0 ? "danger"
    : anomalyCount > 0 || behavCount > 0 ? "warn" : "ok";

  const verdictMsg = attackCount > 0
    ? `${attackCount.toLocaleString()} non‑benign flows detected (${attackRate} of traffic)`
    : anomalyCount > 0
    ? `${anomalyCount.toLocaleString()} statistical anomalies — no confirmed attacks`
    : "All flows classified as benign. No threats detected.";

  // Bar chart data
  const barData = useMemo(() =>
    Object.entries(classCounts)
      .filter(([k]) => k !== "BENIGN")
      .sort((a, b) => b[1] - a[1])
      .slice(0, 12)
      .map(([k, v]) => ({ name: k.length > 14 ? k.slice(0, 13) + "…" : k, count: v })),
    [classCounts]
  );

  const benignCount = classCounts["BENIGN"] ?? (totalFlows - attackCount);
  const pieData = useMemo(() => [
    { name: "Benign", value: benignCount },
    { name: "Attack", value: attackCount },
  ], [benignCount, attackCount]);

  const resultColumns = useMemo(() => {
    if (!previewRows.length) return [];
    const priority = ["predicted_label", "is_anomaly", "behavioral_alert", "rf_attack_prob"];
    const all = Object.keys(previewRows[0]);
    const ordered = [...priority.filter(c => all.includes(c)), ...all.filter(c => !priority.includes(c))];
    return ordered.slice(0, 10);
  }, [previewRows]);

  const filteredRows = useMemo(() => {
    let rows = previewRows;
    if (filter === "anomaly")    rows = rows.filter(r => isTrue(r.is_anomaly));
    if (filter === "behavioral") rows = rows.filter(r => r.behavioral_alert && r.behavioral_alert !== "None");
    if (filter === "attack")     rows = rows.filter(r => r.predicted_label && r.predicted_label !== "BENIGN");
    if (search.trim()) {
      const q = search.toLowerCase();
      rows = rows.filter(r => Object.values(r).some(v => String(v ?? "").toLowerCase().includes(q)));
    }
    return rows;
  }, [previewRows, filter, search]);

  // Handlers
  function handleFile(f) {
    if (!f) return;
    setFile(f); setResults(null); setError(null);
  }

  async function analyze() {
    if (!file || busy) return;
    setBusy(true); setError(null); setResults(null);
    const form = new FormData();
    form.append(file.name.endsWith(".pcap") ? "pcap_file" : "csv_file", file);
    const endpoint = file.name.endsWith(".pcap") ? "/analyze-pcap" : "/analyze-csv";
    try {
      const res = await fetch(`${API_URL}${endpoint}`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.detail ?? `HTTP ${res.status}`);
      setResults(data);
    } catch (e) {
      setError(e.message ?? "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  function downloadCSV() {
    if (!previewRows.length) return;
    const cols = resultColumns;
    const lines = [cols.join(","), ...previewRows.map(r =>
      cols.map(c => JSON.stringify(r[c] ?? "")).join(",")
    )];
    const blob = new Blob([lines.join("\n")], { type: "text/csv" });
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(blob),
      download: `netra_results_${Date.now()}.csv`,
    });
    a.click(); URL.revokeObjectURL(a.href);
  }

  const behavioralAlerts = useMemo(() => {
    if (!summary.behavioral_details) return [];
    return Object.entries(summary.behavioral_details)
      .filter(([, v]) => v && typeof v === "object" && Object.keys(v).length > 0);
  }, [summary]);

  return (
    <div className="app-shell" data-theme={theme}>

      {/* ─── SIDE HERO PANEL ─── */}
      <aside className="hero" aria-label="NetraIDS navigation">
        <NetworkField busy={busy} />

        {/* Brand */}
        <div className="hero-top">
          <div className="brand">
            <div className="brand-logo" aria-hidden="true">
              <Eye size={18} color="var(--accent)" />
            </div>
            <div>
              <h2>{APP_NAME}</h2>
              <div className="brand-tagline">{APP_TAGLINE}</div>
            </div>
          </div>
          <div className="hero-status" aria-live="polite">
            <span className={`status-dot ${apiUp ? "tone-ok" : apiUp === false ? "tone-danger" : "tone-warn"}`} />
            {apiUp ? "ONLINE" : apiUp === false ? "OFFLINE" : "CHECKING"}
          </div>
        </div>

        {/* Big stat */}
        <div className="hero-stats-area">
          <div className="hero-label">Flows Analyzed</div>
          <div className="hero-big-stat">
            {totalFlows > 0 ? totalFlows.toLocaleString() : "—"}
            {totalFlows > 0 && <span>flows</span>}
          </div>
          <div className="hero-sub-stat">
            {results ? `Session: ${new Date().toLocaleTimeString()}` : "No session yet"}
          </div>
        </div>

        {/* Mini stat cards */}
        <div className="hero-cards">
          <div className="hero-card" data-tone={attackCount > 0 ? "danger" : "ok"}>
            <small>Attacks</small>
            <strong>{attackCount > 0 ? attackCount.toLocaleString() : "0"}</strong>
          </div>
          <div className="hero-card" data-tone={anomalyCount > 0 ? "warn" : "ok"}>
            <small>Anomalies</small>
            <strong>{anomalyCount > 0 ? anomalyCount.toLocaleString() : "0"}</strong>
          </div>
          <div className="hero-card" data-tone="blue">
            <small>Benign</small>
            <strong>{benignCount > 0 ? benignCount.toLocaleString() : "—"}</strong>
          </div>
          <div className="hero-card" data-tone={behavCount > 0 ? "warn" : "ok"}>
            <small>Behavioral</small>
            <strong>{behavCount > 0 ? behavCount.toLocaleString() : "0"}</strong>
          </div>
        </div>

        {/* Live ticker */}
        <div className="hero-ticker">
          <div className="ticker-label">▶ Activity Log</div>
          {ticker.slice(0, 4).map((item, i) => (
            <div className="ticker-item" key={i}>
              <span className={`ticker-dot ${item.tone}`} />
              <span>{item.label}</span>
              <span className="ticker-time">{item.time}</span>
            </div>
          ))}
        </div>

        {/* Nav */}
        <nav className="hero-nav" aria-label="Page sections">
          <a className="pill active" href="#analyze">
            <Upload size={14} className="pill-icon" /> Analyze
          </a>
          <a className="pill" href="#stats">
            <Activity size={14} className="pill-icon" /> Statistics
          </a>
          <a className="pill" href="#charts">
            <Network size={14} className="pill-icon" /> Charts
          </a>
          <a className="pill" href="#results">
            <FileText size={14} className="pill-icon" /> Results Table
          </a>
        </nav>

        {/* Footer */}
        <div className="hero-footer">
          <span className="hero-version">v2.0.0 · CICIDS-2017</span>
          <button
            className="icon-button"
            onClick={() => setTheme(t => t === "dark" ? "light" : "dark")}
            aria-label="Toggle theme"
            title="Toggle theme"
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>
        </div>
      </aside>

      {/* ─── MAIN CONTENT ─── */}
      <main className="main-content">

        {/* Top bar */}
        <div className="topbar">
          <div>
            <div className="eyebrow">Network Intelligence Platform</div>
            <h1>Threat Analysis</h1>
          </div>
          <div className="topbar-actions">
            <span className="today">{new Date().toLocaleDateString("en-GB", { weekday:"long", day:"numeric", month:"short", year:"numeric" })}</span>
            <button className="api-button" onClick={() => apiStatus(API_URL).then(setApiUp)} title="Refresh API status">
              <RefreshCw size={13} /> API Status
            </button>
            <button className="icon-button" aria-label="Shield status" title="Security status">
              <ShieldCheck size={15} color={attackCount > 0 ? "var(--danger)" : "var(--ok)"} />
            </button>
          </div>
        </div>

        {/* ── Analyze Panel ── */}
        <section className="panel" id="analyze">
          <div className="panel-heading">
            <div>
              <h3>Upload & Analyze</h3>
              <p>Upload a CIC-IDS flow CSV or a live PCAP capture. The hybrid detector (Random Forest + Isolation Forest) will score every flow.</p>
            </div>
            <span className="panel-chip">HYBRID MODEL</span>
          </div>

          <div className="analyze-row">
            <label
              className="drop-zone"
              role="button"
              tabIndex={0}
              onKeyDown={e => e.key === "Enter" && fileRef.current?.click()}
              onDragOver={e => e.preventDefault()}
              onDrop={e => { e.preventDefault(); handleFile(e.dataTransfer.files[0]); }}
              aria-label="Upload file"
            >
              <div className="drop-icon"><Upload size={16} /></div>
              <div className="drop-text">
                <strong>{file ? file.name : "Drop file here or click to browse"}</strong>
                <small>{file ? `${(file.size / 1024).toFixed(1)} KB · ready` : "Accepts .csv or .pcap"}</small>
              </div>
              <input
                ref={fileRef}
                type="file"
                accept=".csv,.pcap"
                onChange={e => handleFile(e.target.files?.[0])}
                aria-label="File input"
              />
            </label>
            <button className="analyze-button" onClick={analyze} disabled={!file || busy} aria-busy={busy}>
              {busy ? <RefreshCw size={14} className="spin" /> : <Zap size={14} />}
              {busy ? "Analyzing…" : "Run Detection"}
            </button>
          </div>

          {results && !error && (
            <div className="result-message" role="status">
              <span className="result-success"><CheckCircle2 size={16} /> Analysis Complete</span>
              <dl className="result-facts">
                <div><dt>Total Flows</dt><dd>{totalFlows.toLocaleString()}</dd></div>
                <div><dt>Attack Flows</dt><dd>{attackCount.toLocaleString()} ({attackRate})</dd></div>
                <div><dt>Anomalies</dt><dd>{anomalyCount.toLocaleString()} ({anomalyRate})</dd></div>
                <div><dt>File</dt><dd>{file?.name}</dd></div>
              </dl>
              <button className="download-button" onClick={downloadCSV} disabled={!previewRows.length}>
                <Download size={13} /> Export CSV
              </button>
            </div>
          )}

          {error && (
            <div className="error-message" role="alert">
              <AlertTriangle size={15} style={{ display: "inline", marginRight: 6 }} />
              {error}
              <p>Check that the API is running at <code>{API_URL}</code> and the file format is correct.</p>
            </div>
          )}

          {!results && !error && (
            <p className="upload-note">
              The backend API exposes <code>/analyze-csv</code> and <code>/analyze-pcap</code>.
              Start the server with <code>uvicorn api:app --reload</code>.
            </p>
          )}
        </section>

        {/* ── Verdict ── */}
        {results && (
          <div className="verdict" data-tone={verdictTone} role="status">
            {verdictTone === "ok"     && <ShieldCheck size={22} />}
            {verdictTone === "warn"   && <AlertTriangle size={22} />}
            {verdictTone === "danger" && <AlertTriangle size={22} />}
            <div>
              <strong>
                {verdictTone === "ok" && "Network Clear"}
                {verdictTone === "warn" && "Suspicious Activity Detected"}
                {verdictTone === "danger" && "Threat Detected — Immediate Attention Required"}
              </strong>
              <p>{verdictMsg}</p>
            </div>
          </div>
        )}

        {/* ── KPI Stats ── */}
        {results && (
          <div className="stats-grid" id="stats">
            <div className="stat-card" data-tone={totalFlows > 0 ? "blue" : undefined}>
              <div className="stat-top"><div className="stat-icon"><Activity size={13} /></div>Total Flows</div>
              <div className="stat-value">{totalFlows.toLocaleString()}</div>
              <div className="stat-subtitle">Analyzed this session</div>
            </div>
            <div className="stat-card" data-tone={attackCount > 0 ? "danger" : "ok"}>
              <div className="stat-top"><div className="stat-icon"><AlertTriangle size={13} /></div>Attack Flows</div>
              <div className="stat-value">{attackCount.toLocaleString()}</div>
              <div className="stat-subtitle">{attackRate} of traffic · RF classifier</div>
            </div>
            <div className="stat-card" data-tone={anomalyCount > 0 ? "warn" : undefined}>
              <div className="stat-top"><div className="stat-icon"><Eye size={13} /></div>Anomalies</div>
              <div className="stat-value">{anomalyCount.toLocaleString()}</div>
              <div className="stat-subtitle">{anomalyRate} · Isolation Forest</div>
            </div>
            <div className="stat-card" data-tone={behavCount > 0 ? "warn" : undefined}>
              <div className="stat-top"><div className="stat-icon"><Network size={13} /></div>Behavioral Alerts</div>
              <div className="stat-value">{behavCount.toLocaleString()}</div>
              <div className="stat-subtitle">Rule-based heuristics</div>
            </div>
            <div className="stat-card" data-tone="ok">
              <div className="stat-top"><div className="stat-icon"><CheckCircle2 size={13} /></div>Benign Flows</div>
              <div className="stat-value">{benignCount.toLocaleString()}</div>
              <div className="stat-subtitle">{fmtPct(benignCount, totalFlows)} of traffic · clean</div>
            </div>
          </div>
        )}

        {/* ── Behavioral Summary ── */}
        {behavioralAlerts.length > 0 && (
          <section className="panel behavioral-summary">
            <div className="panel-heading">
              <div>
                <h3>Behavioral Rule Alerts</h3>
                <p>Pattern-based heuristics triggered during analysis.</p>
              </div>
              <AlertTriangle size={18} />
            </div>
            <div className="rule-grid">
              {behavioralAlerts.map(([rule, details]) => (
                <div className="rule-card" key={rule}
                  data-tone={String(rule).toLowerCase().includes("flood") ? "danger" : "warn"}>
                  <div className="rule-card-title">{rule.replace(/_/g, " ")}</div>
                  <div className="rule-card-body">
                    {Object.entries(details).slice(0, 3).map(([k, v]) => (
                      <div key={k}><strong>{k}:</strong> {String(v)}</div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* ── Charts ── */}
        {results && (
          <div className="chart-row" id="charts">
            {/* Bar chart */}
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Attack Class Distribution</h3>
                  <p>Non-benign predicted classes by flow count.</p>
                </div>
                <Activity size={17} />
              </div>
              {barData.length > 0 ? (
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={barData} margin={{ top: 4, right: 10, bottom: 40, left: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--line)" vertical={false} />
                    <XAxis dataKey="name" tick={{ ...AXIS_TICK, fontSize: 9 }} angle={-35} textAnchor="end" interval={0} />
                    <YAxis tick={AXIS_TICK} width={38} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "rgba(0,212,255,0.05)" }} />
                    <Bar dataKey="count" fill={BAR_ATTACK} radius={[4, 4, 0, 0]} maxBarSize={36} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="empty-state">No non-benign classes detected.</div>
              )}
            </section>

            {/* Pie chart */}
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Traffic Split</h3>
                  <p>Benign vs. attack ratio.</p>
                </div>
                <Globe size={17} />
              </div>
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%" cy="50%"
                    innerRadius="52%" outerRadius="78%"
                    paddingAngle={3}
                    dataKey="value"
                    label={({ name, percent }) =>
                      percent > 0.03 ? `${name} ${(percent * 100).toFixed(0)}%` : ""
                    }
                    labelLine={false}
                  >
                    {pieData.map((_, i) => (
                      <Cell key={i} fill={i === 0 ? "var(--chart-blue)" : "var(--danger)"} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(v, n) => [v.toLocaleString(), n]} />
                </PieChart>
              </ResponsiveContainer>
            </section>
          </div>
        )}

        {/* ── Results Table ── */}
        {results && (
          <section className="panel results-panel" id="results">
            <div className="panel-heading results-heading">
              <div>
                <h3>Detection Results</h3>
                <p>{filteredRows.length.toLocaleString()} rows shown · {totalFlows.toLocaleString()} total flows analyzed</p>
              </div>
              <Server size={17} />
            </div>

            <div className="table-controls">
              <input
                type="search"
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder="Search flows…"
                aria-label="Search results"
              />
              <select value={filter} onChange={e => setFilter(e.target.value)} aria-label="Filter">
                <option value="all">All flows</option>
                <option value="anomaly">Anomalies only</option>
                <option value="behavioral">Behavioral alerts</option>
                <option value="attack">Non-benign only</option>
              </select>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    {resultColumns.map(col => (
                      <th key={col}>{col.replaceAll("_", " ")}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {filteredRows.map((row, i) => (
                    <tr key={i}>
                      {resultColumns.map(col => (
                        <td key={col}>
                          {col === "is_anomaly" ? (
                            <span className={`table-status ${isTrue(row[col]) ? "danger" : "safe"}`}>
                              {isTrue(row[col]) ? "Anomaly" : "Clean"}
                            </span>
                          ) : col === "predicted_label" && row[col] !== "BENIGN" ? (
                            <span className="table-status danger">{String(row[col])}</span>
                          ) : (
                            formatValue(row[col])
                          )}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <p className="table-note">
              Showing up to 500 preview rows. Use Export CSV for full dataset.
            </p>

            {filteredRows.length === 0 && (
              <div className="empty-state">No rows match your search or filter.</div>
            )}
          </section>
        )}

        {/* Empty landing */}
        {!results && !error && (
          <div className="empty-state" style={{ marginTop: "var(--gap)" }}>
            <Lock size={28} style={{ marginBottom: 10, opacity: 0.3 }} />
            <div>Upload a flow CSV or PCAP file above to begin threat analysis.</div>
          </div>
        )}

      </main>
    </div>
  );
}
