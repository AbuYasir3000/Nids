"""Compare three classifiers on the frozen Phase 5 capture split."""

import argparse
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from .benchmark_captures import (
    ALERT_THRESHOLD,
    MODEL_PARAMETERS,
    benchmark_runtime,
    fit_reference_forest,
    numeric_features,
    split_counts,
    training_arrays,
)
from .benchmark_comparison_models import train_comparison_models
from .benchmark_dataset import DEFAULT_BENCHMARK_MANIFEST, load_benchmark_dataset
from .capture_model_comparison import (
    COMPARISON_VERSION,
    MODEL_LABELS,
    accuracy_metrics,
    attack_scores,
)


REFERENCE_PATH = (
    DEFAULT_BENCHMARK_MANIFEST.parents[1] / "frontend" / "public" / "benchmarks"
    / "cicids2017-model-comparison-v1.reference.json"
)


def _evaluate_scores(scores, test):
    actual = test.labels.ne("BENIGN")
    scores = np.asarray(scores)
    if scores.shape != (len(actual),) or not np.isfinite(scores).all():
        raise ValueError("Each model must return a finite score for every held-out flow.")
    alerts = pd.Series(scores >= ALERT_THRESHOLD, index=actual.index)
    by_capture = {}
    for capture in sorted(test.capture_ids.unique()):
        rows = test.capture_ids.eq(capture)
        by_capture[capture] = accuracy_metrics(actual[rows], alerts[rows])
    return {"overall": accuracy_metrics(actual, alerts), "by_capture": by_capture}


def _train_models(training):
    train_values, train_attack = training_arrays(training)
    return {
        "random_forest": {
            "estimator": fit_reference_forest(train_values, train_attack),
            "model": {
                "estimator": "RandomForestClassifier",
                "parameters": MODEL_PARAMETERS.copy(),
                "score": "Estimated attack probability",
                "imputation": "Training median",
            },
        },
        **train_comparison_models(train_values, train_attack),
    }


def run_comparison(dataset, *, fitted=None):
    """Train all three models on one training split and score identical test rows."""
    fitted = _train_models(dataset.train) if fitted is None else fitted
    test_values = numeric_features(dataset.test.features)
    with threadpool_limits(limits=1):
        scores = {
            name: attack_scores(name, model["estimator"], test_values)
            for name, model in fitted.items()
        }
    return {
        "schema_version": 1,
        "benchmark_version": COMPARISON_VERSION,
        "dataset_version": dataset.dataset_version,
        "dataset_sha256": dataset.dataset_sha256,
        "split_version": dataset.split_version,
        "manifest_sha256": dataset.manifest_sha256,
        "runtime": benchmark_runtime(),
        "preprocessing": {"fit_split": "train", "feature_count": len(dataset.feature_columns)},
        "decision_rule": {"positive_class": "ATTACK (any non-BENIGN label)", "threshold": ALERT_THRESHOLD, "comparison": ">="},
        "interval_method": "95% Wilson score intervals within capture flows",
        "train": split_counts(dataset.train),
        "test": split_counts(dataset.test),
        "models": {
            name: {
                "label": label,
                "model": fitted[name]["model"],
                **_evaluate_scores(scores[name], dataset.test),
            }
            for name, label in MODEL_LABELS.items()
        },
    }


def _save_models(path, dataset, fitted):
    bundle = {
        "schema_version": 1,
        "threshold": ALERT_THRESHOLD,
        "benchmark_version": COMPARISON_VERSION,
        "dataset_sha256": dataset.dataset_sha256,
        "split_version": dataset.split_version,
        "manifest_sha256": dataset.manifest_sha256,
        "feature_columns": tuple(dataset.feature_columns),
        "estimators": {name: model["estimator"] for name, model in fitted.items()},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False)
    temporary_path = Path(temporary.name)
    try:
        with temporary:
            joblib.dump(bundle, temporary, compress=3)
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_BENCHMARK_MANIFEST)
    parser.add_argument("--verify", action="store_true", help="Compare with the bundled graph data.")
    parser.add_argument("--output", type=Path, help="Write the JSON report here instead of stdout.")
    parser.add_argument("--save-models", type=Path, help="Save a fitted model bundle for upload analysis.")
    args = parser.parse_args()
    if args.output and args.save_models and args.output.resolve() == args.save_models.resolve():
        parser.error("--output and --save-models require distinct paths.")
    try:
        dataset = load_benchmark_dataset(args.manifest)
        fitted = _train_models(dataset.train)
        report = run_comparison(dataset, fitted=fitted)
        if args.verify:
            expected = json.loads(REFERENCE_PATH.read_text(encoding="utf-8"))
            if report != expected:
                keys = report.keys() | expected.keys()
                mismatches = sorted(key for key in keys if report.get(key) != expected.get(key))
                raise ValueError(f"Comparison reference mismatch in {', '.join(mismatches)}.")
            print("Model comparison matches the bundled reference.", file=sys.stderr)
        if args.save_models is not None:
            _save_models(args.save_models, dataset, fitted)
            print(f"Saved capture comparison models to {args.save_models}.", file=sys.stderr)
        payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False, sort_keys=True) + "\n"
        if args.output is None:
            print(payload, end="")
        else:
            args.output.write_text(payload, encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Model comparison failed: {exc}\n")


if __name__ == "__main__":
    main()
