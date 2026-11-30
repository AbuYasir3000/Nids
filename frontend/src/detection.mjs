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
  const primarySummary = results.model_serving?.primary;
  const primary = hasPrimaryModel(results) ? {
    alerts: primarySummary?.alert_rows ?? results.evidence_summary?.model_signals?.primary ?? results.flagged_flow_count,
    eligible: primarySummary?.eligible_rows,
    unscored: primarySummary?.unscored_rows,
  } : null;

  let verdict = { tone: "ok", title: primary ? "No primary alerts reported" : "No alerts reported", label: "Analysis complete" };
  if (primary) {
    if (primary.alerts > 0) {
      verdict = { tone: "danger", title: "Primary detector flagged traffic", label: "Review findings" };
    } else if (sourceBurst > 0 || results.high_rate_multiport_flow_count > 0 || targetFlood > 0) {
      verdict = { tone: "warn", title: "Behavioral signals observed", label: "Review findings" };
    } else if (primary.eligible === 0 || primary.alerts == null) {
      verdict = { tone: "warn", title: "Primary scoring unavailable", label: "Review coverage" };
    } else if (primary.unscored > 0) {
      verdict = { tone: "warn", title: "Primary scoring coverage is incomplete", label: "Review coverage" };
    }
  } else if (totals.known > 0) {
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
    primary,
    flagged: results.flagged_flow_count,
    verdict,
  };
}

export function matchesSignal(flow, signal) {
  const label = (flow.predicted_class ?? flow.predicted_label ?? "").trim().toUpperCase();
  switch (signal) {
    case "primary":
      return flow.is_primary_model_alert === true;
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

export function hasPrimaryModel(results) {
  return results?.model_serving?.primary_decision_source === "qualified_candidate"
    || results?.evidence_summary?.model_signals?.primary != null;
}
