"""Evaluate a frozen NetraIDS release on the pinned external flow corpus."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
import hashlib
from itertools import islice
import json
from pathlib import Path
import platform
import sys
from urllib.parse import urlencode, urlsplit

import pandas as pd

from scripts.deployment_smoke import SmokeFailure, new_session, request, wait_for_result, wait_ready
from scripts.freeze_release import ROOT, verify_manifest
from .benchmark_captures import ALERT_THRESHOLD
from .capture_model_comparison import COMPARISON_VERSION, DEFAULT_CAPTURE_COMPARISON_PATH, load_capture_comparison
from .detection_policy import describe_detection_policy
from .evaluation_metrics import compare_detection_flags, summarize_confusion_counts, wilson_interval
from .hybrid_detector import MODEL_DIR, HybridNIDS
from .model_provenance import describe_detector
from .pcap_converter import normalize_flow_columns


DATASET = ROOT / "benchmarks" / "independent-release-v1.json"
CHUNK_ROWS = 16_384
REPORT_VERSION = "netraids-independent-validation-v1"


def fingerprint(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_inputs(manifest_path, capture):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    drift = verify_manifest(ROOT, manifest, models_dir=MODEL_DIR)
    if drift:
        raise ValueError("Release verification failed. " + "; ".join(drift))
    dataset = json.loads(DATASET.read_text(encoding="utf-8"))
    if capture.stat().st_size != dataset["size_bytes"] or fingerprint(capture) != dataset["sha256"]:
        raise ValueError("The capture does not match the pinned publisher CSV size and SHA-256.")
    return manifest, dataset


def record_counts(counters, name, evaluation):
    (tn, fp), (fn, tp) = evaluation["confusion_matrix"]
    counters.setdefault(name, Counter()).update(tn=tn, fp=fp, fn=fn, tp=tp)


def summarize(counters):
    summaries = {}
    for name, counts in counters.items():
        metrics = summarize_confusion_counts(**counts)
        correct = counts["tn"] + counts["tp"]
        total = metrics["evaluated_rows"]
        recall = metrics["attack_recall"]
        fpr = metrics["benign_false_positive_rate"]
        summaries[name] = {
            **metrics,
            "accuracy": correct / total if total else None,
            "accuracy_interval_95": wilson_interval(correct, total),
            "balanced_accuracy": (recall + 1 - fpr) / 2 if recall is not None and fpr is not None else None,
        }
    return summaries


def learned_flags(predictions):
    return {
        "random_forest": predictions["predicted_class"].ne("BENIGN"),
        "isolation_forest": predictions["is_anomaly"],
        "binary_classifier": predictions["is_model_generalized_attack"],
    }


def evaluate(capture, manifest_path, manifest, dataset):
    forest = manifest["models"]["default_random_forest"]
    if forest is None:
        raise ValueError("The release inventory is missing a Random Forest.")
    detector = HybridNIDS(rf_path=MODEL_DIR / forest)
    if not detector.generalized_model_ready:
        raise ValueError("Independent release evaluation requires the frozen binary classifier.")
    comparison = load_capture_comparison()
    provenance = describe_detector(detector, source_format="csv")
    policy = describe_detection_policy(detector, provenance)
    expected = {item["filename"]: item["sha256"] for item in manifest["models"]["files"]}
    for artifact in provenance["models"].values():
        if expected.get(artifact["filename"]) != artifact["sha256"]:
            raise ValueError("A loaded detector artifact does not match the release manifest.")
    if expected.get(DEFAULT_CAPTURE_COMPARISON_PATH.name) != comparison.artifact_sha256:
        raise ValueError("The loaded comparison bundle does not match the release manifest.")

    label_counts = Counter()
    active_counts = {}
    active_alerts_by_label = {}
    comparison_counts = {}
    features = list(dict.fromkeys([*detector.feature_columns, *comparison.feature_columns,
                                   *detector.generalized_feature_columns]))
    with pd.read_csv(capture, encoding="utf-8", chunksize=CHUNK_ROWS, low_memory=False) as chunks:
        for batch in chunks:
            frame = normalize_flow_columns(batch.reset_index(drop=True), features, convert_time_units=False)
            labels = frame.pop("Label").map(dataset["label_mapping"]).astype("string")
            if labels.isna().any():
                raise ValueError("The capture contains an unlabeled row or an unexpected class.")
            label_counts.update(labels.value_counts().to_dict())
            actual = labels.ne("BENIGN")
            # Complete behavioral grouping requires the unmerged source captures.
            values = frame.loc[:, features]
            for name, flags in learned_flags(detector.predict(values)).items():
                record_counts(active_counts, name, compare_detection_flags(actual, flags))
                active_alerts = active_alerts_by_label.setdefault(name, Counter())
                active_alerts.update(flags.groupby(labels).sum().to_dict())
            for name, result in comparison.compare(values, labels)["models"].items():
                record_counts(comparison_counts, name, result["evaluation"])

    if dict(label_counts) != dataset["labeled_flows"] or sum(label_counts.values()) != dataset["total_flows"]:
        raise ValueError("The evaluated label counts differ from the pinned dataset.")
    if fingerprint(capture) != dataset["sha256"]:
        raise ValueError("The capture changed during independent evaluation.")
    return {
        "schema": REPORT_VERSION,
        "release": {"source_tree_sha256": manifest["source"]["tree_sha256"],
                    "manifest_sha256": fingerprint(manifest_path)},
        "dataset": dataset,
        "execution": {"mode": "offline-inference", "os": platform.system(), "architecture": platform.machine()},
        "detector": provenance,
        "detection_policy": {key: policy[key] for key in ("version", "sha256", "signals")},
        "deployment_signals": summarize(active_counts),
        "deployment_alerts_by_label": {
            name: {label: {"flows": int(total), "flagged": int(alerts[label]), "rate": float(alerts[label] / total)}
                   for label, total in label_counts.items()}
            for name, alerts in active_alerts_by_label.items()
        },
        "comparison_bundle": {"filename": DEFAULT_CAPTURE_COMPARISON_PATH.name, "benchmark_version": COMPARISON_VERSION,
                              "sha256": comparison.artifact_sha256, "threshold": ALERT_THRESHOLD},
        "comparison_models": summarize(comparison_counts),
    }


def deployment_receipt(url, capture, manifest_path, manifest, dataset, evaluation):
    url_parts = urlsplit(url)
    if url_parts.scheme != "http" or url_parts.hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Use an HTTP loopback address for the release deployment check.")
    release = evaluation["release"]
    if (release["source_tree_sha256"] != manifest["source"]["tree_sha256"]
            or release["manifest_sha256"] != fingerprint(manifest_path) or evaluation["dataset"] != dataset):
        raise ValueError("The evaluation report refers to a different source or dataset.")
    row_count = dataset["method"]["deployment_sample_rows"]
    with capture.open("rb") as stream:
        sample = b"".join(islice(stream, row_count + 1))
    wait_ready(url)
    token = new_session(url)
    filename = urlencode({"filename": "aseados-release-slice.csv"})
    status, job = request(url, f"/jobs?{filename}", method="POST", token=token, data=sample)
    if status != 202:
        raise SmokeFailure(f"Deployment upload returned HTTP {status}.")
    result = wait_for_result(url, token, job["id"], expected_flows=row_count)
    analysis = result["analysis_manifest"]
    comparison = result["capture_model_comparison"]
    if analysis["capture"]["sha256"] != hashlib.sha256(sample).hexdigest():
        raise ValueError("The deployment reported a different capture fingerprint.")
    same_models = analysis["detector"]["models"] == evaluation["detector"]["models"]
    same_policy = analysis["policy"]["sha256"] == evaluation["detection_policy"]["sha256"]
    same_comparison = (comparison["status"] == "available" and
                       comparison["artifact_sha256"] == evaluation["comparison_bundle"]["sha256"])
    if not (same_models and same_policy and same_comparison):
        raise ValueError("The deployment loaded different models, comparison bundle, or policy.")
    status, replay = request(url, f"/jobs/{job['id']}/replay", token=token)
    if status != 200 or replay["total_windows"] < 1:
        raise ValueError("The deployment did not index the external slice for replay.")
    first_path = f"/jobs/{job['id']}/replay/windows/0"
    window_status, first = request(url, first_path, token=token)
    repeated_status, repeated = request(url, first_path, token=token)
    if window_status != 200 or repeated_status != 200 or first != repeated:
        raise ValueError("Repeated replay requests returned different evidence.")
    return {
        "schema": "netraids-release-deployment-v1",
        "release": release,
        "configured_target": manifest["deployment"]["target"],
        "protocol": "Managed CSV upload on a loopback API",
        "parent_capture_sha256": dataset["sha256"],
        "analysis_manifest": analysis,
        "comparison_bundle": evaluation["comparison_bundle"],
        "replay_windows": replay["total_windows"],
        "timed_flows": replay["timed_flows"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    measure = commands.add_parser("evaluate", help="score every flow with the frozen artifacts")
    measure.add_argument("--verify", type=Path, help="compare the results to an existing report")
    smoke = commands.add_parser("deployment", help="verify deployed model identity and replay on a bounded slice")
    smoke.add_argument("--url", required=True)
    smoke.add_argument("--evaluation", type=Path, required=True)
    for command in (measure, smoke):
        command.add_argument("--capture", type=Path, required=True)
        command.add_argument("--manifest", type=Path, required=True)
        command.add_argument("--output", type=Path)
    options = parser.parse_args()
    try:
        manifest, dataset = verify_inputs(options.manifest, options.capture)
        if options.command == "evaluate":
            with redirect_stdout(sys.stderr):
                result = evaluate(options.capture, options.manifest, manifest, dataset)
            if options.verify and result != json.loads(options.verify.read_text(encoding="utf-8")):
                raise ValueError("Independent results differ from the reference report.")
        else:
            evaluation = json.loads(options.evaluation.read_text(encoding="utf-8"))
            result = deployment_receipt(options.url, options.capture, options.manifest, manifest, dataset, evaluation)

        if options.output:
            with options.output.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, indent=2, sort_keys=True, allow_nan=False)
                stream.write("\n")
        elif options.command == "evaluate" and options.verify:
            print("Independent results match the reference report.")
        else:
            print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    except (KeyError, OSError, SmokeFailure, ValueError) as exc:
        parser.exit(1, f"Release validation failed: {exc}\n")


if __name__ == "__main__":
    main()
