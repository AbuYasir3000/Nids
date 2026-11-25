export function summarizeDetection(results) {
  const classCounts = results.class_counts ?? {};
  const totals = Object.entries(classCounts).reduce(
    (counts, [label, count]) => {
      const category = label.trim().toUpperCase() === "BENIGN" ? "benign" : "known";
      counts[category] += count;
      return counts;
    },
    { benign: 0, known: 0 },
  );
  const binary = results.model_generalized_attack_count ?? results.generalized_attack_count ?? 0;
  const anomalies = results.anomaly_count ?? 0;
  const sourceBurst = results.source_burst_flow_count ?? 0;
  const targetFlood = results.target_flood_flow_count ?? 0;

  let verdict = { tone: "ok", title: "No alerts reported", label: "Analysis complete" };
  if (totals.known > 0) {
    verdict = { tone: "danger", title: "Known attack classes predicted", label: "Review findings" };
  } else if (binary > 0) {
    verdict = { tone: "warn", title: "Binary classifier flagged traffic", label: "Review findings" };
  } else if (anomalies > 0 || sourceBurst > 0 || targetFlood > 0) {
    verdict = { tone: "warn", title: "Anomaly or behavioral signals observed", label: "Review findings" };
  }

  return {
    ...totals,
    binary,
    anomalies,
    sourceBurst,
    targetFlood,
    flagged: results.flagged_flow_count,
    verdict,
  };
}

export function matchesSignal(flow, signal) {
  const label = (flow.predicted_class ?? flow.predicted_label ?? "").trim().toUpperCase();
  switch (signal) {
    case "known":
      return Boolean(label && label !== "BENIGN");
    case "binary":
      return Boolean(flow.is_binary_classifier_attack ?? flow.is_model_generalized_attack ?? flow.is_generalized_attack);
    case "anomaly":
      return flow.is_anomaly === true;
    case "behavioral":
      return Boolean(flow.is_source_burst_alert || flow.is_high_rate_multiport_activity || flow.is_target_flood_activity);
    case "source":
      return flow.is_source_burst_alert === true;
    case "multiport":
      return flow.is_high_rate_multiport_activity === true;
    case "target":
      return flow.is_target_flood_activity === true;
    case "disagreement":
      return flow.model_disagreement === true;
    case "agreement":
      return flow.model_disagreement === false;
    default:
      return true;
  }
}
