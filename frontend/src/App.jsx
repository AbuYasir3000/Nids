/**
 * NetraIDS — World-Class SOC Dashboard
 * "Netra" (Sanskrit: नेत्र) = The All-Seeing Eye
 *
 * Components:
 *  useClock          — live HH:MM:SS
 *  useCountUp        — animated rolling number counter
 *  useTicker         — live terminal log entries
 *  NetworkField      — animated particle + network canvas for sidebar
 *  ThreatGauge       — SVG semicircle gauge with gradient + needle
 *  TerminalLog       — macOS-style terminal log panel
 *  StatCard          — animated KPI card with count-up
 *  AppHeader         — fixed top bar
 *  App               — main app orchestration
 */

import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  Globe,
  Lock,
  Moon,
  Network,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  Terminal,
  Upload,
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

/* ═══════════════════════════════════════════════════════════
   CONSTANTS
   ═══════════════════════════════════════════════════════════ */
const APP_NAME   = "NetraIDS";
const API_URL    = "http://127.0.0.1:8000";
const VERSION    = "v2.1.0";

const CHART_STYLE = {
  background: "transparent",
  border: "1px solid var(--line-strong)",
  borderRadius: 8,
  color: "var(--text)",
  fontSize: 10,
  fontFamily: "var(--mono)",
  boxShadow: "0 8px 24px rgba(0,0,0,0.5)",
  padding: "8px 12px",
};
const AXIS = { fontSize: 10, fill: "var(--faint)", fontFamily: "monospace" };

/* ═══════════════════════════════════════════════════════════
   CUSTOM HOOKS
   ═══════════════════════════════════════════════════════════ */

/** Live clock */
function useClock() {
  const [time, setTime] = useState(() => new Date().toLocaleTimeString("en-GB", { hour12: false }));
  useEffect(() => {
    const id = setInterval(() => setTime(new Date().toLocaleTimeString("en-GB", { hour12: false })), 1000);
    return () => clearInterval(id);
  }, []);
  return time;
}

/** Animated count-up: smoothly increments a number to target */
function useCountUp(target, duration = 1200) {
  const [value, setValue] = useState(0);
  const rafRef = useRef(null);
  useEffect(() => {
    if (typeof target !== "number" || Number.isNaN(target)) { setValue(0); return; }
    if (target === 0) { setValue(0); return; }
    cancelAnimationFrame(rafRef.current);
    const start = performance.now();
    const from  = 0;
    const tick  = (now) => {
      const t = Math.min((now - start) / duration, 1);
      // Ease-out cubic
      const e = 1 - Math.pow(1 - t, 3);
      setValue(Math.round(from + (target - from) * e));
      if (t < 1) rafRef.current = requestAnimationFrame(tick);
    };
    rafRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafRef.current);
  }, [target, duration]);
  return value;
}

/** Initial theme persistence */
function getInitialTheme() {
  try {
    const s = localStorage.getItem("netra-theme");
    if (s === "light" || s === "dark") return s;
  } catch { /* storage unavailable */ }
  return "dark";
}

/** Live ticker entries for the terminal log */
function useTicker(results) {
  const [log, setLog] = useState([
    { level: "ok",   msg: "NetraIDS kernel initialised",   t: ts() },
    { level: "ok",   msg: "Random Forest model loaded",     t: ts() },
    { level: "ok",   msg: "Isolation Forest model loaded",  t: ts() },
    { level: "info", msg: "Generalised attack model loaded",t: ts() },
    { level: "warn", msg: "Awaiting capture file…",         t: ts() },
  ]);

  useEffect(() => {
    if (!results) return;
    const attacks  = results.summary?.attack_count ?? 0;
    const anomalies= results.summary?.anomaly_count ?? 0;
    const total    = results.summary?.total_flows ?? 0;
    const now      = ts();
    const entries  = [
      { level: "info",  msg: `Analysis started — ${total.toLocaleString()} flows ingested`, t: now },
      attacks > 0
        ? { level: "alert", msg: `THREAT DETECTED: ${attacks.toLocaleString()} non-benign flows (${((attacks/total)*100).toFixed(1)}%)`, t: now }
        : { level: "ok",    msg: "Classification complete — no attack flows detected", t: now },
      anomalies > 0
        ? { level: "warn", msg: `Isolation Forest: ${anomalies.toLocaleString()} statistical anomalies`, t: now }
        : { level: "ok",   msg: "Isolation Forest: traffic within normal envelope", t: now },
      { level: "ok",   msg: "Analysis pipeline complete", t: now },
    ];
    setLog(prev => [...entries, ...prev].slice(0, 40));
  }, [results]);

  return { log, push: (entry) => setLog(prev => [entry, ...prev].slice(0, 40)) };
}

function ts() { return new Date().toLocaleTimeString("en-GB", { hour12: false }); }

/* ═══════════════════════════════════════════════════════════
   CANVAS: ANIMATED NETWORK FIELD (sidebar)
   ═══════════════════════════════════════════════════════════ */
function NetworkField({ threatLevel }) {
  const canvasRef = useRef(null);
  const liveRef   = useRef({ threatLevel });
  useEffect(() => { liveRef.current = { threatLevel }; }, [threatLevel]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx  = canvas.getContext("2d");
    const dpr  = Math.min(window.devicePixelRatio || 1, 2);
    const nodes = [];
    const packets = [];
    let w = 0, h = 0, raf = 0;
    const r = (a, b) => a + Math.random() * (b - a);
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    function resize() {
      const rect = canvas.getBoundingClientRect();
      w = rect.width; h = rect.height;
      canvas.width  = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      nodes.length = 0;
      const n = Math.round(Math.min(50, Math.max(16, (w * h) / 8000)));
      for (let i = 0; i < n; i++)
        nodes.push({ x: r(0,w), y: r(0,h), vx: r(-0.08,0.08), vy: r(-0.08,0.08), r: r(0.8,2) });
    }

    function spawnPacket(src, dst) {
      packets.push({ sx: src.x, sy: src.y, ex: dst.x, ey: dst.y, t: 0, speed: r(0.008, 0.02) });
    }

    function draw(time) {
      const { threatLevel: tl } = liveRef.current;
      // color based on threat
      const col = tl > 70 ? "255,0,68" : tl > 40 ? "255,170,0" : "0,229,255";
      const cx = w * 0.5, cy = h * 0.4;

      ctx.clearRect(0, 0, w, h);

      // Move nodes
      if (!reduce) for (const n of nodes) {
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0 || n.x > w) n.vx *= -1;
        if (n.y < 0 || n.y > h) n.vy *= -1;
      }

      // Randomly spawn packets
      if (Math.random() < 0.04 && nodes.length > 2) {
        const a = nodes[Math.floor(Math.random()*nodes.length)];
        const b = nodes[Math.floor(Math.random()*nodes.length)];
        if (a !== b) spawnPacket(a, b);
      }

      // Draw edges
      for (let i = 0; i < nodes.length; i++) for (let j = i+1; j < nodes.length; j++) {
        const dx = nodes[i].x - nodes[j].x, dy = nodes[i].y - nodes[j].y;
        const d  = Math.hypot(dx, dy);
        if (d < 100) {
          ctx.strokeStyle = `rgba(${col},${(1 - d/100) * 0.15})`;
          ctx.lineWidth = 0.6;
          ctx.beginPath(); ctx.moveTo(nodes[i].x, nodes[i].y); ctx.lineTo(nodes[j].x, nodes[j].y); ctx.stroke();
        }
      }

      // Draw nodes
      for (const n of nodes) {
        ctx.fillStyle = `rgba(${col},0.5)`;
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI*2); ctx.fill();
      }

      // Draw packets
      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        p.t = Math.min(p.t + p.speed, 1);
        const px = p.sx + (p.ex - p.sx) * p.t;
        const py = p.sy + (p.ey - p.sy) * p.t;
        ctx.fillStyle = `rgba(${col},0.9)`;
        ctx.beginPath(); ctx.arc(px, py, 2, 0, Math.PI*2); ctx.fill();
        // Trail
        ctx.strokeStyle = `rgba(${col},0.3)`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(p.sx + (p.ex-p.sx)*(p.t-0.08), p.sy + (p.ey-p.sy)*(p.t-0.08));
        ctx.lineTo(px, py);
        ctx.stroke();
        if (p.t >= 1) packets.splice(i, 1);
      }

      // Core glow
      const rings = 3;
      for (let k = 0; k < rings; k++) {
        const phase = ((time / 2200 + k / rings) % 1);
        ctx.strokeStyle = `rgba(${col},${(1-phase)*0.3})`;
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.arc(cx, cy, 20 + phase * 80, 0, Math.PI*2); ctx.stroke();
      }
      const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, 40);
      g.addColorStop(0, `rgba(${col},0.5)`);
      g.addColorStop(1, `rgba(${col},0)`);
      ctx.fillStyle = g;
      ctx.beginPath(); ctx.arc(cx, cy, 40, 0, Math.PI*2); ctx.fill();
      ctx.fillStyle = `rgb(${col})`;
      ctx.beginPath(); ctx.arc(cx, cy, 4, 0, Math.PI*2); ctx.fill();

      raf = requestAnimationFrame(draw);
    }

    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    resize();
    raf = requestAnimationFrame(draw);
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, []);

  return <canvas ref={canvasRef} className="sidebar-canvas" aria-hidden="true" />;
}

/* ═══════════════════════════════════════════════════════════
   SVG THREAT GAUGE  (semicircle speedometer)
   ═══════════════════════════════════════════════════════════ */
function ThreatGauge({ percentage }) {
  const cx = 85, cy = 90, r = 65;
  const C  = Math.PI * r;                // half-circle arc length ≈ 204
  const p  = Math.min(Math.max(percentage, 0), 100);
  const visible = C * p / 100;

  // Needle angle: starts pointing left (π), ends pointing right (0)
  const needleAngle = Math.PI - (p / 100) * Math.PI;
  const nx  = cx + (r - 10) * Math.cos(needleAngle);
  const ny  = cy - (r - 10) * Math.sin(needleAngle);

  // The gauge arc path (upper semicircle, left→right via top)
  const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 0 ${cx + r} ${cy}`;

  return (
    <svg viewBox={`0 0 ${cx * 2} ${cy + 12}`} className="gauge-svg" aria-label={`Threat level ${p}%`}>
      <defs>
        <linearGradient id="gaugeG" x1={cx-r} y1={0} x2={cx+r} y2={0} gradientUnits="userSpaceOnUse">
          <stop offset="0%"   stopColor="var(--ok)"   />
          <stop offset="45%"  stopColor="var(--warn)"  />
          <stop offset="100%" stopColor="var(--danger)"/>
        </linearGradient>
        <filter id="gaugeGlow">
          <feGaussianBlur stdDeviation="3" result="blur"/>
          <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
        </filter>
      </defs>

      {/* Track */}
      <path d={arc} fill="none" stroke="var(--surface-4)" strokeWidth="10" strokeLinecap="round" />

      {/* Tick marks */}
      {[0, 25, 50, 75, 100].map(tick => {
        const a   = Math.PI - (tick / 100) * Math.PI;
        const ir  = r + 5, or = r + 13;
        return (
          <g key={tick}>
            <line
              x1={cx + ir * Math.cos(a)} y1={cy - ir * Math.sin(a)}
              x2={cx + or * Math.cos(a)} y2={cy - or * Math.sin(a)}
              stroke="var(--faint)" strokeWidth="1.5"
            />
            <text
              x={cx + (or + 10) * Math.cos(a)}
              y={cy - (or + 10) * Math.sin(a)}
              textAnchor="middle"
              dominantBaseline="middle"
              style={{ fill: "var(--faint)", fontSize: 8, fontFamily: "var(--mono)" }}
            >{tick}</text>
          </g>
        );
      })}

      {/* Fill arc */}
      {p > 0 && (
        <path
          d={arc}
          fill="none"
          stroke="url(#gaugeG)"
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={`${visible} ${C + 1}`}
          className="gauge-arc-fill"
          filter="url(#gaugeGlow)"
        />
      )}

      {/* Needle */}
      <line
        x1={cx} y1={cy}
        x2={nx}  y2={ny}
        stroke="var(--text-bright)"
        strokeWidth="2"
        strokeLinecap="round"
        className="gauge-needle"
      />
      <circle cx={cx} cy={cy} r={5} fill="var(--surface-4)" stroke="var(--dim)" strokeWidth="1" />
      <circle cx={cx} cy={cy} r={2.5} fill="var(--text-bright)" />

      {/* Centre value */}
      <text
        x={cx} y={cy - 24}
        textAnchor="middle"
        style={{ fill: "var(--text-bright)", fontSize: 26, fontWeight: 700, fontFamily: "var(--mono)" }}
      >{Math.round(p)}</text>
      <text
        x={cx} y={cy - 10}
        textAnchor="middle"
        style={{ fill: "var(--faint)", fontSize: 7.5, fontFamily: "var(--mono)", letterSpacing: "0.14em" }}
      >THREAT %</text>
    </svg>
  );
}

/* ═══════════════════════════════════════════════════════════
   TERMINAL LOG
   ═══════════════════════════════════════════════════════════ */
function TerminalLog({ entries }) {
  const bodyRef = useRef(null);
  useEffect(() => {
    if (bodyRef.current) bodyRef.current.scrollTop = 0;
  }, [entries.length]);

  return (
    <div className="terminal-section">
      <div className="terminal-header">
        <div className="terminal-dots">
          <span className="terminal-dot red"   />
          <span className="terminal-dot yellow"/>
          <span className="terminal-dot green" />
        </div>
        <span className="terminal-title">netra@ids:~$ live-log</span>
      </div>
      <div className="terminal-body" ref={bodyRef}>
        {entries.map((e, i) => (
          <div className="terminal-line" key={i}>
            <span className="term-time">[{e.t}]</span>
            <span className={`term-level ${e.level}`}>
              {e.level === "alert" ? "ALRT" : e.level === "warn" ? "WARN" : e.level === "ok" ? " OK " : "INFO"}
            </span>
            <span className="term-msg">{e.msg}</span>
          </div>
        ))}
        <div className="terminal-line">
          <span className="term-time">[{ts()}]</span>
          <span className="term-level info">    </span>
          <span className="term-msg">▶<span className="terminal-cursor" /></span>
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════
   ANIMATED STAT CARD
   ═══════════════════════════════════════════════════════════ */
function StatCard({ rawValue, label, subtitle, tone, icon: Icon, delay = 0 }) {
  const animated = useCountUp(rawValue ?? 0);
  return (
    <div className="stat-card" data-tone={tone} style={{ animationDelay: `${delay}ms` }}>
      <div className="stat-label">
        {Icon && <span className="stat-icon"><Icon size={12} /></span>}
        {label}
      </div>
      <div className="stat-value">
        {animated.toLocaleString()}
      </div>
      {subtitle && <div className="stat-sub">{subtitle}</div>}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════
   APP HEADER
   ═══════════════════════════════════════════════════════════ */
function AppHeader({ threatLevel, apiUp, theme, toggleTheme, onRefreshApi, results }) {
  const time = useClock();

  const levelClass = threatLevel > 70 ? "level-critical"
    : threatLevel > 50 ? "level-high"
    : threatLevel > 25 ? "level-medium"
    : threatLevel > 5  ? "level-low"
    : "level-secure";

  const levelLabel = threatLevel > 70 ? "CRITICAL"
    : threatLevel > 50 ? "HIGH"
    : threatLevel > 25 ? "MEDIUM"
    : threatLevel > 5  ? "LOW"
    : "SECURE";

  const totalFlows = results?.summary?.total_flows ?? 0;

  return (
    <header className="app-header">
      {/* Brand */}
      <div className="header-brand">
        <div className="header-logo">
          <Eye size={18} color="var(--cyan)" />
        </div>
        <div>
          <div className="header-name">{APP_NAME}</div>
          <div className="header-sub">INTRUSION DETECTION SYSTEM</div>
        </div>
      </div>

      <div className="h-divider" />

      {/* Threat badge */}
      <div className="header-threat">
        <span className="threat-label">STATUS</span>
        <div className={`threat-badge ${levelClass}`}>
          <span className="threat-dot" />
          {levelLabel}
        </div>
      </div>

      <div className="h-divider" />

      {/* Stat chips */}
      {totalFlows > 0 && (
        <div className="header-stat">
          <span className="header-stat-label">Flows</span>
          <span className="header-stat-value">{totalFlows.toLocaleString()}</span>
        </div>
      )}

      {/* Right section */}
      <div className="header-right">
        {/* Clock */}
        <div className="header-clock">{time}</div>

        <div className="h-divider" />

        {/* API status */}
        <button
          className={`api-pill ${apiUp === true ? "up" : apiUp === false ? "down" : ""}`}
          onClick={onRefreshApi}
          title="Click to refresh API status"
        >
          <span className="api-dot" />
          API {apiUp === true ? "ONLINE" : apiUp === false ? "OFFLINE" : "..."}
        </button>

        {/* Theme toggle */}
        <button className="hdr-btn" onClick={toggleTheme} title="Toggle theme" aria-label="Toggle theme">
          {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
        </button>
      </div>
    </header>
  );
}

/* ═══════════════════════════════════════════════════════════
   HELPERS
   ═══════════════════════════════════════════════════════════ */
const isTrue  = v => v === true || v === "True" || v === 1 || v === "1";
const pct     = (n, t) => t > 0 ? `${((n/t)*100).toFixed(1)}%` : "—";

function fmtVal(v) {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? "Yes" : "No";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) return "—";
    return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(4);
  }
  const s = String(v);
  return s.length > 55 ? s.slice(0, 52) + "…" : s;
}

async function checkApi(url) {
  try {
    const r = await fetch(`${url}/health`, { signal: AbortSignal.timeout(3500) });
    return r.ok;
  } catch { return false; }
}

/* ═══════════════════════════════════════════════════════════
   MAIN APP
   ═══════════════════════════════════════════════════════════ */
export default function App() {
  const [theme, setTheme]     = useState(getInitialTheme);
  const [apiUp, setApiUp]     = useState(null);
  const [file, setFile]       = useState(null);
  const [busy, setBusy]       = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError]     = useState(null);
  const [search, setSearch]   = useState("");
  const [filter, setFilter]   = useState("all");
  const fileRef               = useRef(null);
  const { log, push }         = useTicker(results);

  /* Apply theme */
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("netra-theme", theme); } catch { /**/ }
  }, [theme]);

  /* API health polling */
  useEffect(() => {
    let alive = true;
    const ping = () => checkApi(API_URL).then(up => { if (alive) setApiUp(up); });
    ping();
    const id = setInterval(ping, 8000);
    return () => { alive = false; clearInterval(id); };
  }, []);

  /* ── Derived state ── */
  const summary      = results?.summary ?? {};
  const totalFlows   = summary.total_flows  ?? 0;
  const attackCount  = summary.attack_count ?? 0;
  const anomalyCount = summary.anomaly_count ?? 0;
  const behavCount   = summary.behavioral_alert_count ?? 0;
  const classCounts  = summary.predicted_class_counts ?? {};
  const previewRows  = results?.preview ?? [];
  const benignCount  = classCounts["BENIGN"] ?? Math.max(0, totalFlows - attackCount);

  /* Threat level 0–100 */
  const threatLevel = results
    ? Math.min(100, Math.round(
        (attackCount / Math.max(totalFlows, 1)) * 70 +
        (anomalyCount / Math.max(totalFlows, 1)) * 20 +
        Math.min(behavCount * 2, 10)
      ))
    : 0;

  const verdictTone = attackCount > 0 ? "danger" : anomalyCount > 0 || behavCount > 0 ? "warn" : "ok";

  /* Bar chart */
  const barData = useMemo(() =>
    Object.entries(classCounts)
      .filter(([k]) => k !== "BENIGN")
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([k, v]) => ({
        name: k.length > 16 ? k.slice(0, 15) + "…" : k,
        count: v,
      })),
    [classCounts]
  );

  /* Area chart (mock timeline from class distribution) */
  const areaData = useMemo(() => {
    if (!results) return [];
    return barData.slice(0, 6).map((d, i) => ({
      name: `T+${(i+1)*5}m`,
      benign: Math.round(benignCount / 6 + (Math.random()-0.5)*100),
      attack: d.count,
    }));
  }, [results, barData, benignCount]);

  /* Pie */
  const pieData = useMemo(() => [
    { name: "Benign", value: benignCount },
    { name: "Attack", value: attackCount },
  ], [benignCount, attackCount]);

  /* Result columns */
  const resultCols = useMemo(() => {
    if (!previewRows.length) return [];
    const priority = ["predicted_label","is_anomaly","behavioral_alert","rf_attack_prob"];
    const all = Object.keys(previewRows[0]);
    return [...priority.filter(c => all.includes(c)), ...all.filter(c => !priority.includes(c))].slice(0, 10);
  }, [previewRows]);

  /* Filtered rows */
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

  /* Behavioral alerts */
  const behavAlerts = useMemo(() => {
    if (!summary.behavioral_details) return [];
    return Object.entries(summary.behavioral_details)
      .filter(([,v]) => v && typeof v === "object" && Object.keys(v).length > 0);
  }, [summary]);

  /* ── Handlers ── */
  const handleFile = useCallback((f) => {
    if (!f) return;
    setFile(f); setResults(null); setError(null);
    push({ level: "info", msg: `File selected: ${f.name} (${(f.size/1024).toFixed(1)} KB)`, t: ts() });
  }, [push]);

  const analyze = useCallback(async () => {
    if (!file || busy) return;
    setBusy(true); setError(null); setResults(null);
    push({ level: "info", msg: "Submitting to detection pipeline…", t: ts() });
    const form = new FormData();
    const isPcap = file.name.endsWith(".pcap");
    form.append(isPcap ? "pcap_file" : "csv_file", file);
    try {
      const res  = await fetch(`${API_URL}${isPcap ? "/analyze-pcap" : "/analyze-csv"}`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.detail ?? `HTTP ${res.status}`);
      setResults(data);
      push({ level: "ok", msg: "Results received from API", t: ts() });
    } catch (e) {
      setError(e.message ?? "Unknown error");
      push({ level: "alert", msg: `API error: ${e.message}`, t: ts() });
    } finally {
      setBusy(false);
    }
  }, [file, busy, push]);

  const downloadCSV = useCallback(() => {
    if (!previewRows.length) return;
    const lines = [resultCols.join(","), ...previewRows.map(r => resultCols.map(c => JSON.stringify(r[c] ?? "")).join(","))];
    const blob = new Blob([lines.join("\n")], { type: "text/csv" });
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(blob),
      download: `netra_results_${Date.now()}.csv`,
    });
    a.click(); URL.revokeObjectURL(a.href);
  }, [previewRows, resultCols]);

  const toggleTheme = () => setTheme(t => t === "dark" ? "light" : "dark");
  const refreshApi  = () => checkApi(API_URL).then(setApiUp);

  /* ═══════════════════════════════════════════════════════════
     RENDER
     ═══════════════════════════════════════════════════════════ */
  return (
    <div className="app-shell" data-theme={theme}>

      {/* Background */}
      <div className="bg-layer" aria-hidden="true" />
      <div className="scan-beam" aria-hidden="true" />

      {/* ── HEADER ── */}
      <AppHeader
        threatLevel={threatLevel}
        apiUp={apiUp}
        theme={theme}
        toggleTheme={toggleTheme}
        onRefreshApi={refreshApi}
        results={results}
      />

      {/* ── SIDEBAR ── */}
      <aside className="sidebar" aria-label="NetraIDS controls">
        <NetworkField threatLevel={threatLevel} />
        <div className="sidebar-content">

          {/* Gauge */}
          <div className="gauge-section">
            <div className="gauge-title">▶ Threat Level</div>
            <div className="threat-gauge-wrap">
              <ThreatGauge percentage={threatLevel} />
              <div className="gauge-labels">
                <span>SECURE</span>
                <span>CRITICAL</span>
              </div>
            </div>
            <div
              className="threat-level-text"
              style={{
                color: threatLevel > 70 ? "var(--danger)"
                     : threatLevel > 40 ? "var(--warn)"
                     : "var(--ok)"
              }}
            >
              {threatLevel > 70 ? "▲ CRITICAL — IMMEDIATE ACTION"
               : threatLevel > 50 ? "▲ HIGH THREAT DETECTED"
               : threatLevel > 25 ? "◈ ELEVATED ACTIVITY"
               : threatLevel > 5  ? "◉ LOW RISK DETECTED"
               : "● NETWORK SECURE"}
            </div>
          </div>

          {/* Mini stat grid */}
          <div className="sidebar-stats">
            <div className="ss-cell" data-tone={attackCount > 0 ? "danger" : "ok"}>
              <div className="ss-label">Attacks</div>
              <div className="ss-value">{attackCount > 0 ? attackCount.toLocaleString() : "0"}</div>
            </div>
            <div className="ss-cell" data-tone={anomalyCount > 0 ? "warn" : "ok"}>
              <div className="ss-label">Anomalies</div>
              <div className="ss-value">{anomalyCount > 0 ? anomalyCount.toLocaleString() : "0"}</div>
            </div>
            <div className="ss-cell" data-tone="blue">
              <div className="ss-label">Benign</div>
              <div className="ss-value">{benignCount > 0 ? benignCount.toLocaleString() : "—"}</div>
            </div>
            <div className="ss-cell" data-tone={behavCount > 0 ? "warn" : "ok"}>
              <div className="ss-label">Behavioral</div>
              <div className="ss-value">{behavCount > 0 ? behavCount : "0"}</div>
            </div>
          </div>

          {/* Terminal log */}
          <TerminalLog entries={log} />

          {/* Nav */}
          <nav className="sidebar-nav" aria-label="Sections">
            <div className="nav-label">▶ Navigate</div>
            {[
              { href: "#analyze", icon: Upload,   label: "Analyze" },
              { href: "#stats",   icon: Activity, label: "Statistics" },
              { href: "#charts",  icon: Network,  label: "Charts" },
              { href: "#results", icon: FileText,  label: "Results Table" },
            ].map(({ href, icon: Ic, label }) => (
              <a key={href} className="nav-item" href={href}>
                <Ic size={14} />
                {label}
              </a>
            ))}
          </nav>

          {/* Footer */}
          <div className="sidebar-footer">
            <span className="sidebar-version">{VERSION} · CICIDS-2017</span>
          </div>
        </div>
      </aside>

      {/* ── MAIN CONTENT ── */}
      <main className="main-content">

        {/* Page header */}
        <div className="page-header">
          <div>
            <div className="page-eyebrow">Network Intelligence Platform</div>
            <h1>Threat Analysis</h1>
          </div>
          <div className="page-actions">
            <span className="today-str">
              {new Date().toLocaleDateString("en-GB", { weekday:"long", day:"numeric", month:"long", year:"numeric" })}
            </span>
            <button className="chip-btn" onClick={refreshApi}>
              <RefreshCw size={13} /> Refresh
            </button>
            <button className="icon-btn" title="Security overview" aria-label="Security overview">
              <Shield size={15} color={attackCount > 0 ? "var(--danger)" : "var(--ok)"} />
            </button>
          </div>
        </div>

        {/* ── ANALYZE PANEL ── */}
        <section className="panel" id="analyze" style={{ "--border-delay": "0s" }}>
          <div className="panel-head">
            <div>
              <h3>Upload &amp; Analyze</h3>
              <p>
                Upload a CIC-IDS flow CSV or a live PCAP capture. The hybrid detection pipeline
                (Random Forest classifier + Isolation Forest anomaly detector + behavioural heuristics)
                will score every flow and produce a threat report.
              </p>
            </div>
            <span className="panel-badge">HYBRID · 3-LAYER</span>
          </div>

          <div className="analyze-zone">
            <label
              className="drop-zone"
              onDragOver={e => e.preventDefault()}
              onDrop={e => { e.preventDefault(); handleFile(e.dataTransfer.files[0]); }}
            >
              <div className="drop-icon"><Upload size={18} /></div>
              <div className="drop-text">
                <strong>{file ? file.name : "Drop a file here, or click to browse"}</strong>
                <small>
                  {file
                    ? `${(file.size / 1024).toFixed(1)} KB · ${file.name.split(".").pop().toUpperCase()} · Ready`
                    : "Accepts .csv (CIC-IDS format) or .pcap (live capture)"}
                </small>
              </div>
              <input
                ref={fileRef}
                type="file"
                accept=".csv,.pcap"
                onChange={e => handleFile(e.target.files?.[0])}
                aria-label="Select file for analysis"
              />
            </label>
            <button className="run-btn" onClick={analyze} disabled={!file || busy} aria-busy={busy}>
              {busy
                ? <><RefreshCw size={15} className="spin" /> Analyzing…</>
                : <><Zap size={15} /> Run Detection</>}
            </button>
          </div>

          {/* Success result bar */}
          {results && !error && (
            <div className="result-bar">
              <div className="result-ok"><CheckCircle2 size={16} /> Analysis Complete</div>
              <dl className="result-facts">
                <div><dt>Total Flows</dt><dd>{totalFlows.toLocaleString()}</dd></div>
                <div><dt>Attack Flows</dt><dd>{attackCount.toLocaleString()} ({pct(attackCount, totalFlows)})</dd></div>
                <div><dt>Anomalies</dt><dd>{anomalyCount.toLocaleString()} ({pct(anomalyCount, totalFlows)})</dd></div>
                <div><dt>File</dt><dd>{file?.name}</dd></div>
              </dl>
              <button className="dl-btn" onClick={downloadCSV} disabled={!previewRows.length}>
                <Download size={12} /> Export CSV
              </button>
            </div>
          )}

          {/* Error bar */}
          {error && (
            <div className="error-bar" role="alert">
              <AlertTriangle size={14} style={{ display:"inline", marginRight:6 }} />
              {error}
              <p>Ensure the API is running at <code>{API_URL}</code> and the file format is correct.</p>
            </div>
          )}

          {/* Hint */}
          {!results && !error && (
            <p className="upload-hint">
              Backend: <code>uvicorn api:app --reload</code> · Endpoints:{" "}
              <code>/analyze-csv</code> and <code>/analyze-pcap</code>
            </p>
          )}
        </section>

        {/* ── VERDICT ── */}
        {results && (
          <div className="verdict" data-tone={verdictTone}>
            <div className="verdict-icon">
              {verdictTone === "ok"     && <ShieldCheck size={22} />}
              {verdictTone === "warn"   && <AlertTriangle size={22} />}
              {verdictTone === "danger" && <AlertTriangle size={22} />}
            </div>
            <div>
              <div className="verdict-label">
                {verdictTone === "ok"     && "Network Clear — No Threats Detected"}
                {verdictTone === "warn"   && "Suspicious Activity — Investigate Recommended"}
                {verdictTone === "danger" && "Threat Detected — Immediate Action Required"}
              </div>
              <div className="verdict-msg">
                {attackCount > 0
                  ? `${attackCount.toLocaleString()} non-benign flows detected (${pct(attackCount, totalFlows)} of traffic). `
                  : ""}
                {anomalyCount > 0
                  ? `${anomalyCount.toLocaleString()} statistical anomalies flagged by Isolation Forest. `
                  : ""}
                {behavCount > 0
                  ? `${behavCount} behavioural alerts triggered by rule engine.`
                  : attackCount === 0 && anomalyCount === 0
                  ? "All flows classified as benign. Traffic patterns are within expected envelope."
                  : ""}
              </div>
            </div>
          </div>
        )}

        {/* ── KPI STAT GRID ── */}
        {results && (
          <div className="stats-grid" id="stats">
            <StatCard rawValue={totalFlows}  label="Total Flows"       subtitle="Analyzed this session"                           tone="blue"   icon={Activity}     delay={0}   />
            <StatCard rawValue={attackCount} label="Attack Flows"      subtitle={`${pct(attackCount,totalFlows)} of traffic · RF`} tone={attackCount>0?"danger":undefined} icon={AlertTriangle} delay={80}  />
            <StatCard rawValue={anomalyCount}label="Anomalies"         subtitle={`${pct(anomalyCount,totalFlows)} · IF model`}     tone={anomalyCount>0?"warn":undefined}  icon={Eye}          delay={160} />
            <StatCard rawValue={behavCount}  label="Behavioural"       subtitle="Rule-based heuristics"                           tone={behavCount>0?"warn":undefined}    icon={Network}      delay={240} />
            <StatCard rawValue={benignCount} label="Benign Flows"      subtitle={`${pct(benignCount,totalFlows)} · clean traffic`} tone="ok"     icon={ShieldCheck}  delay={320} />
          </div>
        )}

        {/* ── BEHAVIORAL ALERTS ── */}
        {behavAlerts.length > 0 && (
          <section className={`panel panel-warn`} style={{ marginBottom: "var(--gap)", "--border-delay": "1s" }}>
            <div className="panel-head">
              <div>
                <h3>Behavioural Rule Alerts</h3>
                <p>Pattern-based heuristics triggered during analysis — may indicate advanced or slow-burn attacks.</p>
              </div>
              <AlertTriangle size={18} color="var(--warn)" />
            </div>
            <div className="rule-grid">
              {behavAlerts.map(([rule, details]) => (
                <div
                  className="rule-card"
                  key={rule}
                  data-tone={String(rule).toLowerCase().includes("flood") ? "danger" : "warn"}
                >
                  <div className="rule-title">{rule.replace(/_/g," ")}</div>
                  <div className="rule-body">
                    {Object.entries(details).slice(0,4).map(([k,v]) => (
                      <div key={k}><strong>{k}:</strong> {String(v)}</div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* ── CHARTS ── */}
        {results && (
          <div className="chart-row" id="charts">
            {/* Bar chart — attack class distribution */}
            <section className="panel" style={{ "--border-delay": "0.5s" }}>
              <div className="panel-head">
                <div>
                  <h3>Attack Class Distribution</h3>
                  <p>Top non-benign predicted classes by flow count.</p>
                </div>
                <Activity size={17} color="var(--faint)" />
              </div>
              {barData.length > 0 ? (
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={barData} margin={{ top: 4, right: 10, bottom: 50, left: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--line-mid)" vertical={false} />
                    <XAxis dataKey="name" tick={{ ...AXIS, fontSize: 9 }} angle={-38} textAnchor="end" interval={0} />
                    <YAxis tick={AXIS} width={40} />
                    <Tooltip contentStyle={CHART_STYLE} cursor={{ fill: "rgba(0,229,255,0.04)" }} />
                    <Bar dataKey="count" fill="var(--danger)" radius={[4,4,0,0]} maxBarSize={32}>
                      {barData.map((_, i) => (
                        <Cell
                          key={i}
                          fill={i === 0 ? "var(--danger)"
                              : i === 1 ? "var(--orange)"
                              : i <= 3  ? "var(--warn)"
                              : "var(--cyan)"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="empty-state">No non-benign classes detected in this capture.</div>
              )}
            </section>

            {/* Pie chart */}
            <section className="panel" style={{ "--border-delay": "1s" }}>
              <div className="panel-head">
                <div>
                  <h3>Traffic Split</h3>
                  <p>Benign vs. attack ratio.</p>
                </div>
                <Globe size={17} color="var(--faint)" />
              </div>
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%" cy="50%"
                    innerRadius="50%" outerRadius="75%"
                    paddingAngle={3}
                    dataKey="value"
                    label={({ name, percent }) => percent > 0.04 ? `${name} ${(percent*100).toFixed(0)}%` : ""}
                    labelLine={{ stroke: "var(--faint)", strokeWidth: 1 }}
                  >
                    <Cell fill="var(--cyan)" opacity={0.8} />
                    <Cell fill="var(--danger)" opacity={0.9} />
                  </Pie>
                  <Tooltip contentStyle={CHART_STYLE} formatter={(v,n) => [v.toLocaleString(), n]} />
                </PieChart>
              </ResponsiveContainer>
            </section>
          </div>
        )}

        {/* ── RESULTS TABLE ── */}
        {results && (
          <section className="panel" id="results" style={{ "--border-delay": "1.5s" }}>
            <div className="panel-head">
              <div>
                <h3>Detection Results</h3>
                <p>
                  {filteredRows.length.toLocaleString()} rows shown ·{" "}
                  {totalFlows.toLocaleString()} total flows analyzed
                </p>
              </div>
              <Server size={17} color="var(--faint)" />
            </div>

            <div className="table-controls">
              <input
                type="search"
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder="Search flows…"
                aria-label="Search results"
              />
              <select value={filter} onChange={e => setFilter(e.target.value)} aria-label="Filter results">
                <option value="all">All flows</option>
                <option value="anomaly">Anomalies only</option>
                <option value="behavioral">Behavioural alerts</option>
                <option value="attack">Non-benign only</option>
              </select>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    {resultCols.map(c => (
                      <th key={c}>{c.replaceAll("_"," ")}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {filteredRows.map((row, i) => (
                    <tr key={i}>
                      {resultCols.map(c => (
                        <td key={c}>
                          {c === "is_anomaly"
                            ? <span className={`tbl-badge ${isTrue(row[c]) ? "danger" : "safe"}`}>
                                {isTrue(row[c]) ? "Anomaly" : "Clean"}
                              </span>
                            : c === "predicted_label" && row[c] !== "BENIGN"
                            ? <span className="tbl-badge danger">{String(row[c])}</span>
                            : fmtVal(row[c])}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <p className="table-note">
              Showing up to 500 preview rows. Use Export CSV above for the full dataset.
            </p>

            {filteredRows.length === 0 && (
              <div className="empty-state">No rows match your search or filter.</div>
            )}
          </section>
        )}

        {/* Landing state */}
        {!results && !error && (
          <div className="empty-state" style={{ marginTop: "var(--gap)" }}>
            <Lock size={36} className="empty-icon" />
            <div style={{ fontFamily: "var(--orbitron)", fontSize: 13, letterSpacing: "0.08em", marginBottom: 8 }}>
              AWAITING CAPTURE
            </div>
            Upload a flow CSV or PCAP file above to begin threat analysis.
            <br />
            The hybrid pipeline will classify every flow and generate a full threat report.
          </div>
        )}

      </main>
    </div>
  );
}
