"""Compare individual detection signals with labeled capture rows."""

from math import sqrt

import pandas as pd
from pandas.api.types import is_bool_dtype

from .flow_contract import normalize_flow_labels


_BOOLEAN_VALUES = {
    "true": True, "false": False, "1": True, "0": False, "1.0": True, "0.0": False,
}
_WILSON_Z_95 = 1.959963984540054


def parse_alert_flags(values):
    """Preserve valid decisions and mark unrecognized values as missing."""
    if values is None or is_bool_dtype(values.dtype):
        return values
    tokens = values.astype("string").str.strip().str.casefold()
    return tokens.map(_BOOLEAN_VALUES).astype("boolean")


def wilson_interval(successes, total):
    """Return a 95% Wilson interval for a binomial proportion."""
    if not total:
        return None
    proportion = successes / total
    z_squared = _WILSON_Z_95 ** 2
    denominator = 1 + z_squared / total
    center = proportion + z_squared / (2 * total)
    margin = _WILSON_Z_95 * sqrt(
        (proportion * (1 - proportion) + z_squared / (4 * total)) / total
    )
    lower = max(0.0, (center - margin) / denominator) if successes else 0.0
    upper = min(1.0, (center + margin) / denominator) if successes < total else 1.0
    return [lower, upper]


def compare_detection_flags(actual_attack, predicted_alert):
    """Score aligned nullable attack labels and alert decisions."""
    tn = fp = fn = tp = 0
    if predicted_alert is not None:
        scored = actual_attack.notna() & predicted_alert.notna()
        actual = actual_attack[scored].to_numpy(dtype=bool)
        alerted = predicted_alert[scored].to_numpy(dtype=bool)
        tn = int((~actual & ~alerted).sum())
        fp = int((~actual & alerted).sum())
        fn = int((actual & ~alerted).sum())
        tp = int((actual & alerted).sum())

    return summarize_confusion_counts(tn, fp, fn, tp, available=predicted_alert is not None)


def summarize_confusion_counts(tn, fp, fn, tp, *, available=True):
    """Summarize counts pooled from disjoint batches of labeled flows."""
    benign = tn + fp
    attacks = fn + tp
    alerts = fp + tp
    return {
        "available": available,
        "evaluated_rows": benign + attacks,
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "attack_precision": tp / alerts if alerts else None,
        "attack_recall": tp / attacks if attacks else None,
        "benign_false_positive_rate": fp / benign if benign else None,
        "attack_recall_interval_95": wilson_interval(tp, attacks),
        "benign_false_positive_rate_interval_95": wilson_interval(fp, benign),
    }


def build_evaluation_summary(actual_labels, results, *, binary_threshold=None):
    """Score each detector's alert decision against capture ground truth.

    Labels are normalized with the flow contract. Pass a Series with the same
    row index as results, or None for an unlabeled capture. Non-benign labels,
    including previously unseen classes, count as attack ground truth.
    A detector is available when its decision column and required deployment
    threshold are present. Rows with a missing label or a missing or invalid
    decision do not count toward that detector's metrics.
    """
    if actual_labels is None:
        labels = pd.Series(pd.NA, index=results.index, dtype="string")
    else:
        labels = normalize_flow_labels(actual_labels)
        if not labels.index.equals(results.index):
            raise ValueError("Ground-truth labels and predictions must share the same row index.")
    actual_attack = labels.ne("BENIGN")
    benign_rows = int(actual_attack.eq(False).sum())
    attack_rows = int(actual_attack.sum())
    total_rows = len(results)
    labeled_rows = benign_rows + attack_rows

    rf_predictions = results.get("predicted_class")
    rf_alerts = None
    if rf_predictions is not None:
        rf_alerts = normalize_flow_labels(rf_predictions).ne("BENIGN")

    threshold = float(binary_threshold) if binary_threshold is not None else None
    if threshold is not None and not 0 <= threshold <= 1:
        threshold = None
    binary_alerts = None
    if threshold is not None:
        binary_flags = results.get("is_model_generalized_attack", results.get("is_generalized_attack"))
        binary_alerts = parse_alert_flags(binary_flags)

    return {
        "ground_truth": {
            "total_rows": total_rows,
            "labeled_rows": labeled_rows,
            "unlabeled_rows": total_rows - labeled_rows,
            "benign_rows": benign_rows,
            "attack_rows": attack_rows,
        },
        "signals": {
            "random_forest": compare_detection_flags(actual_attack, rf_alerts),
            "binary_classifier": {
                **compare_detection_flags(actual_attack, binary_alerts),
                "threshold": threshold,
            },
            "isolation_forest": compare_detection_flags(
                actual_attack, parse_alert_flags(results.get("is_anomaly"))
            ),
        },
    }
