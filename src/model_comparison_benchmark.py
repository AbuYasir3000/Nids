"""Summarize the pinned development evaluation for model comparison."""

from collections import Counter
from copy import deepcopy
import math
import re

from .evaluation_metrics import summarize_confusion_counts, wilson_interval


LEGACY_PRIMARY_ID = "legacy_primary"
COMPARISON_MODEL_LABELS = {
    LEGACY_PRIMARY_ID: "Legacy primary",
    "random_forest": "Random Forest",
    "linear_regression": "Linear Regression",
    "logistic_regression": "Logistic Regression",
    "deep_learning": "Deep Learning",
    "isolation_forest": "Isolation Forest",
    "boosted_trees": "Boosted Trees",
    "always_benign": "Always benign",
}
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _nonnegative_integer(count):
    return type(count) is int and count >= 0


def _fingerprint(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _development_population(development, holdouts, contract_sha256):
    receipt = development["receipt"]
    groups = development["recording_groups"]
    split = holdouts["development_partition"]
    if (split != "development_test" or receipt["filename"] != f"{split}.csv"
            or not groups or groups != holdouts["development_recording_groups"]
            or len(set(groups)) != len(groups) or not _fingerprint(receipt["sha256"])):
        raise ValueError("Benchmark recording groups or split identity differ from the frozen protocol.")

    labels = Counter()
    for source_labels in receipt["by_source_and_label"].values():
        if any(not _nonnegative_integer(count) for count in source_labels.values()):
            raise ValueError("Benchmark label counts must be nonnegative integers.")
        labels.update(source_labels)
    benign = labels["BENIGN"]
    attacks = labels.total() - benign

    seen_captures = set()
    input_rows = eligible_rows = 0
    exclusions = Counter()
    for coverage in development["coverage"]:
        capture = coverage["capture_id"]
        raw, scored = coverage["input_rows"], coverage["scored_rows"]
        omitted = coverage["excluded_by_reason"]
        if (not capture or capture in seen_captures or not _nonnegative_integer(raw)
                or not _nonnegative_integer(scored)
                or any(not _nonnegative_integer(count) for count in omitted.values())
                or raw != scored + sum(omitted.values())):
            raise ValueError("Benchmark capture coverage is incomplete or inconsistent.")
        seen_captures.add(capture)
        input_rows += raw
        eligible_rows += scored
        exclusions.update(omitted)
    if eligible_rows != receipt["rows"] or eligible_rows != labels.total() or not benign or not attacks:
        raise ValueError("Benchmark coverage and labeled population totals disagree.")
    return {
        "id": "cicids2017-development-test",
        "label": f'{development["name"]} held-out recording day',
        "split": split,
        "recording_groups": list(groups),
        "sha256": receipt["sha256"],
        "total_rows": input_rows,
        "eligible_rows": eligible_rows,
        "labeled_rows": labels.total(),
        "benign_rows": benign,
        "attack_rows": attacks,
        "feature_contract_sha256": contract_sha256,
        "exclusions": dict(sorted(exclusions.items())),
    }


def _scored_model(model_id, entry, selection, fit, population, baseline_id):
    artifact, cutoff = entry["artifact"], entry["cutoff"]
    digest, score_kind = artifact["sha256"], fit["score_kind"]
    threshold = cutoff["threshold"]
    if (artifact != fit["artifact"] or not _fingerprint(digest)
            or artifact["filename"] != f"{model_id}.joblib"
            or selection["candidate_id"] != model_id or selection["artifact_sha256"] != digest
            or selection["artifact_bytes"] != artifact["size_bytes"] or selection["score_kind"] != score_kind
            or cutoff != selection["cutoff"] or cutoff["comparison"] != ">"
            or type(threshold) not in (int, float) or not math.isfinite(threshold)):
        raise ValueError(f"Benchmark artifact or operating point differs from the frozen records for {model_id}.")

    metrics = entry["pooled"]
    (tn, fp), (fn, tp) = metrics["confusion_matrix"]
    benign, attacks, eligible = population["benign_rows"], population["attack_rows"], population["eligible_rows"]
    if (any(not _nonnegative_integer(count) for count in (tn, fp, fn, tp))
            or (tn + fp, fn + tp) != (benign, attacks)
            or (model_id == baseline_id and fp + tp != 0)):
        raise ValueError(f"Benchmark confusion counts disagree with the shared population for {model_id}.")
    expected = {
        **summarize_confusion_counts(tn, fp, fn, tp), "scored_rows": eligible,
        "negative_rows": benign, "positive_rows": attacks,
        "accuracy": (tn + tp) / eligible, "accuracy_interval_95": wilson_interval(tn + tp, eligible),
        "balanced_accuracy": (tp / attacks + tn / benign) / 2,
        "attack_f1": 2 * tp / (2 * tp + fp + fn),
    }
    if (any(metrics[key] != value for key, value in expected.items())
            or not _fingerprint(metrics["score_sha256"])
            or any(not 0 <= metrics[key] <= 1 for key in ("average_precision", "roc_auc"))):
        raise ValueError(f"Benchmark metric values or score receipt are inconsistent for {model_id}.")
    return {
        "id": model_id, "label": COMPARISON_MODEL_LABELS[model_id],
        "role": "baseline" if model_id == baseline_id else "candidate", "status": "scored",
        "artifact_sha256": digest, "score_kind": score_kind,
        "cutoff": {"comparison": cutoff["comparison"], "threshold": threshold, "source": "phase18_calibration"},
        "metrics": deepcopy(metrics),
        "predictions": {"attack": fp + tp, "benign": tn + fn},
        "reason": None,
    }


def build_comparison_benchmark(catalog):
    """Build a read-only report from the records already verified by ServingCatalog."""
    evaluation, selection, receipt, fingerprints = (
        catalog.evaluation, catalog.selection, catalog.receipt, catalog.fingerprints,
    )
    protocol = catalog.protocol
    if (evaluation["version"] != "netraids-phase19-evaluation-v1"
            or evaluation["protocol_sha256"] != fingerprints["protocol_sha256"]
            or evaluation["calibration_selection_sha256"] != fingerprints["selection_sha256"]
            or evaluation["phase18_nominee"] != selection["nominee"]
            or selection["protocol_sha256"] != fingerprints["protocol_sha256"]
            or selection["candidate_receipt_sha256"] != fingerprints["candidate_receipt_sha256"]
            or protocol["candidate_receipt_sha256"] != fingerprints["candidate_receipt_sha256"]
            or selection["corpus_manifest_sha256"] != receipt["corpus_manifest_sha256"]
            or receipt["contract_sha256"] != fingerprints["contract_sha256"]
            or not _fingerprint(fingerprints["evaluation_sha256"])):
        raise ValueError("Benchmark provenance does not match the frozen records.")

    development = evaluation["development_testbed"]
    population = _development_population(development, protocol["holdouts"], fingerprints["contract_sha256"])
    baseline_id = protocol["calibration"]["baseline_id"]
    model_ids = [model_id for model_id in COMPARISON_MODEL_LABELS if model_id != LEGACY_PRIMARY_ID]
    if (set(model_ids) != {*protocol["calibration"]["candidate_ids"], baseline_id}
            or any(set(records) != set(model_ids) for records in (
                development["candidates"], selection["results"], receipt["candidates"],
            ))):
        raise ValueError("Benchmark model identities do not match the frozen comparison population.")

    models = [{
        "id": LEGACY_PRIMARY_ID, "label": COMPARISON_MODEL_LABELS[LEGACY_PRIMARY_ID],
        "role": "primary", "status": "unavailable", "artifact_sha256": None,
        "score_kind": None, "cutoff": None, "metrics": None, "predictions": None,
        "reason": "The frozen development evaluation has no shared-population scores for the legacy primary.",
    }]
    models.extend(_scored_model(
        model_id, development["candidates"][model_id], selection["results"][model_id],
        receipt["candidates"][model_id], population, baseline_id,
    ) for model_id in model_ids)
    return {
        "schema_version": 1,
        "scope": "development_benchmark",
        "status": "available",
        "population": population,
        "models": models,
        "reference_sha256": fingerprints["evaluation_sha256"],
        "note": "The seven scored models share one held-out CIC-IDS2017 recording day. "
                "The Wilson intervals are descriptive flow-level summaries for that recording.",
    }
