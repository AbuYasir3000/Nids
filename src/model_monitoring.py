"""Measure capture drift and compare passive shadow predictions."""

import argparse
import json
import math
from pathlib import Path
import re

import numpy as np
import pandas as pd

from .benchmark_dataset import load_benchmark_dataset
from .evaluation_metrics import compare_detection_flags, wilson_interval
from .flow_contract import PACKET_COUNT_FEATURES, normalize_flow_labels, normalize_packet_counts


DEFAULT_DRIFT_REFERENCE = Path(__file__).resolve().parents[1] / "benchmarks" / "capture-drift-v1.json"
DRIFT_VERSION = "argus-capture-drift-v1"
DRIFT_FEATURES = ("Flow Duration", "Flow Packets/s", *PACKET_COUNT_FEATURES)
_QUANTILES = (0.25, 0.5, 0.75, 0.9, 0.99)
_MAX_MODEL_VALUE = float(np.finfo(np.float32).max)
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _observed_values(frame, name):
    if name not in frame:
        return np.empty(0, dtype=float)
    values = frame[name]
    normalized = (
        normalize_packet_counts(values) if name in PACKET_COUNT_FEATURES
        else pd.to_numeric(values, errors="coerce")
    )
    observed = normalized.to_numpy(dtype=float, na_value=np.nan)
    return observed[(observed >= 0) & (observed <= _MAX_MODEL_VALUE)]


def _bucket_counts(values, boundaries):
    indexes = np.searchsorted(boundaries, values, side="right")
    return np.bincount(indexes, minlength=len(boundaries) + 1)


def build_drift_reference(benchmark):
    """Freeze distribution buckets using the benchmark's training captures."""
    training = benchmark.train.features
    features = []
    for name in DRIFT_FEATURES:
        values = _observed_values(training, name)
        if not len(values):
            raise ValueError(f"The drift reference needs observed training values for {name}.")
        boundaries = np.unique(np.quantile(values, _QUANTILES, method="linear"))
        features.append({
            "name": name,
            "boundaries": boundaries.tolist(),
            "counts": _bucket_counts(values, boundaries).tolist(),
        })
    return {
        "schema_version": 1,
        "version": DRIFT_VERSION,
        "reference": {
            "dataset_version": benchmark.dataset_version,
            "split_version": benchmark.split_version,
            "manifest_sha256": benchmark.manifest_sha256,
            "training_rows": len(training),
        },
        "features": features,
    }


def _valid_feature(feature, training_rows):
    boundaries = feature.get("boundaries")
    counts = feature.get("counts")
    return (
        isinstance(boundaries, list) and 0 < len(boundaries) <= len(_QUANTILES)
        and all(type(edge) in (int, float) and 0 <= edge <= _MAX_MODEL_VALUE for edge in boundaries)
        and all(left < right for left, right in zip(boundaries, boundaries[1:]))
        and isinstance(counts, list) and len(counts) == len(boundaries) + 1
        and all(type(count) is int and count >= 0 for count in counts)
        and 0 < sum(counts) <= training_rows
    )


def load_drift_reference(path=DEFAULT_DRIFT_REFERENCE):
    """Read and validate the frozen baseline before using it on uploads."""
    baseline = json.loads(Path(path).read_text(encoding="utf-8"))
    if (
        not isinstance(baseline, dict) or baseline.get("schema_version") != 1
        or baseline.get("version") != DRIFT_VERSION
    ):
        raise ValueError("Unsupported drift reference schema or version.")
    reference = baseline.get("reference")
    if not isinstance(reference, dict):
        raise ValueError("Drift reference provenance is missing.")
    training_rows = reference.get("training_rows")
    digest = reference.get("manifest_sha256")
    if (
        type(training_rows) is not int or training_rows <= 0
        or not isinstance(digest, str) or not _SHA256.fullmatch(digest)
        or any(not isinstance(reference.get(key), str) or not reference[key].strip()
               for key in ("dataset_version", "split_version"))
    ):
        raise ValueError("Drift reference provenance is invalid.")
    features = baseline.get("features")
    if (
        not isinstance(features, list) or not all(isinstance(feature, dict) for feature in features)
        or tuple(feature.get("name") for feature in features) != DRIFT_FEATURES
        or not all(_valid_feature(feature, training_rows) for feature in features)
    ):
        raise ValueError("Drift reference buckets are invalid.")
    return baseline


def measure_capture_drift(frame, reference):
    """Compare observed values in fixed buckets using total variation distance.

    Coverage counts show missing and invalid observations separately. Every
    bucket includes its lower edge and excludes its upper edge. A null edge
    denotes an unbounded side of the observed-value distribution.
    """
    features = []
    for feature in reference["features"]:
        name = feature["name"]
        values = _observed_values(frame, name)
        counts = _bucket_counts(values, feature["boundaries"]).tolist()
        reference_counts = feature["counts"]
        observed = len(values)
        reference_observed = sum(reference_counts)
        distance = None
        if observed:
            distance = min(1.0, math.fsum(
                abs(capture / observed - baseline / reference_observed)
                for capture, baseline in zip(counts, reference_counts)
            ) / 2)
        bounds = [None, *feature["boundaries"], None]
        features.append({
            "name": name,
            "observed_rows": observed,
            "missing_rows": len(frame) - observed,
            "reference_observed_rows": reference_observed,
            "distance": distance,
            "buckets": [
                {"lower": lower, "upper": upper, "capture_count": capture, "reference_count": baseline}
                for lower, upper, capture, baseline in zip(bounds, bounds[1:], counts, reference_counts)
            ],
        })
    return {
        "version": reference["version"],
        "total_flows": len(frame),
        "reference": reference["reference"].copy(),
        "features": features,
    }


def _labeled_metrics(actual, predictions, alerts):
    metrics = compare_detection_flags(actual.ne("BENIGN"), alerts)
    metrics["class_accuracy"] = int(predictions.eq(actual).sum()) / len(actual)
    return metrics


def compare_shadow_model(active_labels, shadow_labels, actual_labels=None):
    """Compare jointly observed live and shadow classifications on the same flows."""
    active = normalize_flow_labels(active_labels)
    shadow = normalize_flow_labels(shadow_labels)
    actual = normalize_flow_labels(actual_labels) if actual_labels is not None else None
    if not active.index.equals(shadow.index) or (actual is not None and not active.index.equals(actual.index)):
        raise ValueError("Live, shadow, and ground-truth labels must share the same row index.")

    paired = active.notna() & shadow.notna()
    active = active.loc[paired]
    shadow = shadow.loc[paired]
    active_alerts = active.ne("BENIGN")
    shadow_alerts = shadow.ne("BENIGN")
    compared = len(active)
    class_differences = int(active.ne(shadow).sum())
    active_only = int((active_alerts & ~shadow_alerts).sum())
    shadow_only = int((shadow_alerts & ~active_alerts).sum())
    alert_differences = active_only + shadow_only

    active_evaluation = shadow_evaluation = None
    if actual is not None:
        actual = actual.loc[paired]
        valid = actual.notna()
        if valid.any():
            scored = actual.loc[valid]
            active_evaluation = _labeled_metrics(scored, active.loc[valid], active_alerts.loc[valid])
            shadow_evaluation = _labeled_metrics(scored, shadow.loc[valid], shadow_alerts.loc[valid])
    return {
        "compared_rows": compared,
        "class_disagreement_rows": class_differences,
        "class_disagreement_rate": class_differences / compared if compared else None,
        "class_disagreement_interval_95": wilson_interval(class_differences, compared),
        "alert_disagreement_rows": alert_differences,
        "alert_disagreement_rate": alert_differences / compared if compared else None,
        "alert_disagreement_interval_95": wilson_interval(alert_differences, compared),
        "active_only_alerts": active_only,
        "shadow_only_alerts": shadow_only,
        "active_evaluation": active_evaluation,
        "shadow_evaluation": shadow_evaluation,
    }


def main():
    parser = argparse.ArgumentParser(description="Rebuild the capture drift baseline from Phase 5 training data.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--output", type=Path, help="Write the regenerated reference JSON to this path.")
    mode.add_argument("--verify", action="store_true", help="Verify the bundled reference is reproducible.")
    args = parser.parse_args()
    reference = build_drift_reference(load_benchmark_dataset())
    encoded = json.dumps(reference, allow_nan=False, indent=2) + "\n"
    if args.verify:
        if DEFAULT_DRIFT_REFERENCE.read_bytes() != encoded.encode("utf-8"):
            parser.exit(1, "The drift reference differs from the Phase 5 training baseline.\n")
        print("Drift reference matches the Phase 5 training baseline.")
    elif args.output:
        args.output.write_bytes(encoded.encode("utf-8"))
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
