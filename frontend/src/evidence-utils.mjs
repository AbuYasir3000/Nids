export const BEHAVIORS = [
  ["is_source_burst_alert", "Source burst"],
  ["is_high_rate_multiport_activity", "Multiport activity"],
  ["is_target_flood_activity", "Target flood"],
];

export function binaryScore(flow) {
  const score = flow.binary_classifier_score ?? flow.generalized_attack_probability;
  return Number.isFinite(score) ? score : null;
}

export function observed(value) {
  return value == null || String(value).trim() === "" ? "Unavailable" : String(value);
}

export function endpoint(ip, port) {
  const host = observed(ip);
  if (port == null || port === "") return host;
  if (host === "Unavailable") return `Port ${port}`;
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function flowLabel(flow) {
  return flow.flow_number == null
    ? (flow.flow_identifier ?? flow.flow_id ?? "Unnamed flow")
    : `Flow ${flow.flow_number.toLocaleString()}`;
}
