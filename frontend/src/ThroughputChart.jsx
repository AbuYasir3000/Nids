import { AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid, ResponsiveContainer } from "recharts";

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

export default function ThroughputChart({ history }) {
  return (
    <div style={{ height: 180, marginBottom: 24 }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={history} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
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
          <Area type="monotone" dataKey="mbps" stroke="var(--accent)" fillOpacity={1} fill="url(#simGlow)" isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
