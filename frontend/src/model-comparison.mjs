const percentage = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 4 });
const falseAlertScales = [0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1];

export function isRate(value) {
  return Number.isFinite(value) && value >= 0 && value <= 1;
}

export function formatComparisonRate(value) {
  if (!isRate(value)) return "Unavailable";
  if (value > 0 && value < 0.000001) return `<${percentage.format(0.000001)}`;
  if (value < 1 && value > 0.999999) return `>${percentage.format(0.999999)}`;
  return percentage.format(value);
}

export function falseAlertScale(models) {
  const values = models.filter((model) => model.status === "scored")
    .map((model) => model.metrics?.benign_false_positive_rate).filter(isRate);
  const peak = Math.max(0, ...values);
  return falseAlertScales.find((limit) => peak <= limit);
}

export function predictionDistribution(predictions) {
  const { attack, benign } = predictions ?? {};
  if (![attack, benign].every((count) => Number.isSafeInteger(count) && count >= 0)) return null;
  const total = attack + benign;
  return { attack, benign, attackShare: total > 0 ? attack / total : null };
}

export function comparisonFilename(report) {
  const label = String(report.population?.id ?? report.scope).replace(/[^a-z0-9-]+/gi, "-").replace(/^-+|-+$/g, "").slice(0, 96);
  return `netra-model-comparison-${label || "report"}.json`;
}
