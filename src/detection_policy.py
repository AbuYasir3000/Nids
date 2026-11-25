"""Version the decision rules and thresholds of an active detector."""

import hashlib
import json
import math
from numbers import Integral, Real
from pathlib import PureWindowsPath

if __package__:
    from .traffic_features import (
        PORT_DIVERSITY_BENIGN_QUANTILE,
        PORT_DIVERSITY_THRESHOLD,
        TARGET_FLOOD_FLOW_THRESHOLD,
        TARGET_FLOOD_MAX_FORWARD_PACKETS,
        TARGET_FLOOD_UNANSWERED_SHARE,
    )
else:
    from traffic_features import (
        PORT_DIVERSITY_BENIGN_QUANTILE,
        PORT_DIVERSITY_THRESHOLD,
        TARGET_FLOOD_FLOW_THRESHOLD,
        TARGET_FLOOD_MAX_FORWARD_PACKETS,
        TARGET_FLOOD_UNANSWERED_SHARE,
    )


DETECTION_POLICY_VERSION = "netra-detection-policy-v1"


def _finite_number(value):
    if isinstance(value, bool) or not isinstance(value, Real) or not math.isfinite(value):
        return None
    return int(value) if isinstance(value, Integral) else float(value)


def read_threshold_calibration(artifact):
    """Keep the development calibration fields supplied with a fitted model."""
    capture = artifact.get("calibration_capture")
    fields = {
        "binary_classifier": {
            "target_false_positive_rate": "calibration_target_fpr",
            "observed_false_positive_rate": "calibration_observed_fpr",
            "observed_attack_recall": "calibration_attack_recall",
        },
        "source_burst": {
            "target_false_positive_rate": "calibration_target_fpr",
            "observed_false_positive_rate": "source_burst_calibration_fpr",
            "observed_attack_recall": "source_burst_attack_recall",
        },
    }
    calibration = {}
    for signal, keys in fields.items():
        measured = {}
        for name, key in keys.items():
            value = _finite_number(artifact.get(key))
            if value is not None and 0 <= value <= 1:
                measured[name] = value
        if isinstance(capture, str) and capture.strip():
            measured["capture"] = PureWindowsPath(capture.strip()).name
        if measured:
            calibration[signal] = {"scope": "development_capture", **measured}
    return calibration


def _condition(metric, operator, value, unit=None):
    condition = {"metric": metric, "operator": operator, "value": value}
    if unit is not None:
        condition["unit"] = unit
    return condition


def _signal(label, kind, enabled, summary, source, conditions, *, artifact=None, **details):
    """Create a displayable signal description with any available provenance."""
    signal = {
        "label": label,
        "kind": kind,
        "enabled": enabled,
        "threshold_summary": summary if enabled else "Unavailable",
        "threshold_source": source,
        "conditions": [condition.copy() for condition in conditions] if enabled else [],
    }
    if artifact:
        signal["artifact"] = artifact.copy()
    signal.update({key: value.copy() if isinstance(value, dict) else value for key, value in details.items() if value})
    return signal


def describe_detection_policy(detector, detector_provenance):
    """Snapshot the loaded policy independently of the capture being scored."""
    models = detector_provenance["models"]
    thresholds = detector_provenance["thresholds"]
    calibration = getattr(detector, "threshold_calibration", {})
    binary_cutoff = thresholds.get("binary_classifier")
    binary_enabled = (
        bool(getattr(detector, "generalized_model_ready", False))
        and binary_cutoff is not None
        and 0 <= binary_cutoff <= 1
    )
    source_cutoff = thresholds.get("source_burst_flows_per_minute")
    source_conditions = [_condition("Source flows per minute", ">", source_cutoff, "flows/min")]
    offset = thresholds.get("isolation_forest_offset")
    binary_model = models.get("binary_classifier")

    signals = {
        "random_forest": _signal(
            "Random Forest", "model",
            getattr(detector, "rf_model", None) is not None or "random_forest" in models,
            "Predicted class differs from BENIGN", "Categorical policy",
            [_condition("Predicted class", "!=", "BENIGN")],
            artifact=models.get("random_forest"),
        ),
        "binary_classifier": _signal(
            "Binary classifier", "model", binary_enabled,
            f"Attack score > {binary_cutoff}", "Cutoff saved with the classifier",
            [_condition("Attack score", ">", binary_cutoff)],
            artifact=binary_model, calibration=calibration.get("binary_classifier"),
        ),
        "isolation_forest": _signal(
            "Isolation Forest", "model",
            getattr(detector, "if_model", None) is not None or "isolation_forest" in models,
            "Centered anomaly score < 0", "Estimator decision boundary",
            [_condition("Centered anomaly score", "<", 0)],
            artifact=models.get("isolation_forest"),
            parameters={"estimator_offset": offset} if offset is not None else None,
        ),
        "source_burst": _signal(
            "Source burst", "rule", source_cutoff is not None,
            f"Source flows per minute > {source_cutoff}", "Cutoff saved with the binary classifier",
            source_conditions, artifact=binary_model, calibration=calibration.get("source_burst"),
            applies_to="Flows in matching source-minute windows.",
        ),
        "high_rate_multiport": _signal(
            "High-rate multiport", "rule", source_cutoff is not None,
            f"Source flows per minute > {source_cutoff} and distinct ports > {PORT_DIVERSITY_THRESHOLD}",
            "Saved source cutoff and CIC-IDS2017 benign port-diversity cutoff",
            [*source_conditions, _condition("Distinct destination ports per source minute", ">", PORT_DIVERSITY_THRESHOLD, "ports")],
            artifact=binary_model,
            parameters={"benign_port_diversity_quantile": PORT_DIVERSITY_BENIGN_QUANTILE},
            applies_to="Flows in matching source-minute windows.",
        ),
        "target_flood": _signal(
            "Target flood", "rule", True,
            f"Flows with packet counts per target minute > {TARGET_FLOOD_FLOW_THRESHOLD} and qualifying share ≥ {TARGET_FLOOD_UNANSWERED_SHARE:.0%}",
            "Development rule defaults",
            [
                _condition("Flows with packet counts per target minute", ">", TARGET_FLOOD_FLOW_THRESHOLD, "flows/min"),
                _condition("Share of all target-minute flows meeting the qualifying packet counts", ">=", TARGET_FLOOD_UNANSWERED_SHARE),
                _condition("Qualifying flow forward packet count", ">=", 1, "packets"),
                _condition("Qualifying flow forward packet count", "<=", TARGET_FLOOD_MAX_FORWARD_PACKETS, "packets"),
                _condition("Qualifying flow backward packet count", "==", 0, "packets"),
            ],
            applies_to="Flows in matching destination-minute windows.",
        ),
    }
    snapshot = {"schema_version": 1, "version": DETECTION_POLICY_VERSION, "signals": signals}
    payload = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return {**snapshot, "sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest()}
