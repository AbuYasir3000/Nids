"""Measure the saved detection policy on a labeled flow CSV."""

import argparse
from contextlib import redirect_stdout
import hashlib
import json
from pathlib import Path
import sys

from .detection_policy import describe_detection_policy
from .detection_policy_metrics import evaluate_detection_policy
from .flow_contract import normalize_flow_labels, read_flow_csv
from .hybrid_detector import HybridNIDS
from .model_provenance import describe_detector
from .pcap_converter import normalize_flow_columns
from .traffic_features import behavioral_flow_metadata


def evaluate_capture(path, detector):
    frame = normalize_flow_columns(
        read_flow_csv(path, low_memory=False), detector.feature_columns, convert_time_units=False,
    ).reset_index(drop=True)
    if "Label" not in frame.columns:
        raise ValueError("The flow CSV needs a Label column.")
    labels = normalize_flow_labels(frame.pop("Label"))
    if not labels.notna().any():
        raise ValueError("The flow CSV has no usable ground-truth labels.")

    predictions = detector.predict(frame)
    metadata = behavioral_flow_metadata(frame)
    provenance = describe_detector(detector, source_format="csv")
    policy = describe_detection_policy(detector, provenance)
    policy["evaluation"] = evaluate_detection_policy(labels, predictions, metadata, policy)
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return {
        "schema_version": 1,
        "capture": {"filename": path.name, "sha256": digest.hexdigest(), "total_flows": len(frame)},
        "detector": provenance,
        "detection_policy": policy,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Labeled CIC-compatible flow CSV")
    parser.add_argument("--output", type=Path, help="Write JSON to a file instead of stdout.")
    args = parser.parse_args()
    if args.output is not None and args.output.resolve() == args.capture.resolve():
        parser.error("The report output must be different from the input capture.")
    try:
        with redirect_stdout(sys.stderr):
            detector = HybridNIDS()
            report = evaluate_capture(args.capture, detector)
        payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        if args.output is None:
            print(payload, end="")
        else:
            args.output.write_text(payload, encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Policy evaluation failed: {exc}\n")


if __name__ == "__main__":
    main()
