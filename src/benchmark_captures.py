"""Reproduce the capture-separated CIC-IDS2017 reference benchmark."""

import argparse
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from .benchmark_dataset import DEFAULT_BENCHMARK_MANIFEST, load_benchmark_dataset
from .evaluation_metrics import compare_detection_flags


BENCHMARK_VERSION = "cicids2017-rf-binary-v1"
REFERENCE_PATH = DEFAULT_BENCHMARK_MANIFEST.with_suffix(".reference.json")
ALERT_THRESHOLD = 0.5
MODEL_PARAMETERS = {
    "n_estimators": 40,
    "max_depth": 14,
    "min_samples_leaf": 2,
    "class_weight": "balanced_subsample",
    "random_state": 409,
    "n_jobs": 1,
}
BENCHMARK_PACKAGES = (
    "cloudpickle", "joblib", "narwhals", "numpy", "pandas", "python-dateutil",
    "scikit-learn", "scipy", "six", "threadpoolctl",
)


def numeric_features(frame):
    numeric = frame.apply(pd.to_numeric, errors="coerce")
    values = numeric.to_numpy(dtype="float64", na_value=np.nan, copy=True)
    values[np.abs(values) > np.finfo(np.float32).max] = np.nan
    return values


def training_arrays(training):
    values = numeric_features(training.features)
    labels = training.labels.ne("BENIGN")
    if labels.isna().any() or labels.nunique() != 2:
        raise ValueError("Training must contain labeled benign and attack flows.")
    unavailable = training.features.columns[np.isnan(values).all(axis=0)]
    if len(unavailable):
        raise ValueError(f"No usable training values for features: {', '.join(unavailable)}.")
    return values, labels.to_numpy(dtype=bool)


def fit_reference_forest(values, labels):
    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("classifier", RandomForestClassifier(**MODEL_PARAMETERS)),
    ])
    return model.fit(values, labels)


def split_counts(split):
    return {
        "rows": len(split.features),
        "captures": {
            str(capture): int(count)
            for capture, count in split.capture_ids.value_counts().sort_index().items()
        },
        "labels": {
            str(label): int(count)
            for label, count in split.labels.value_counts().sort_index().items()
        },
    }


def _installed_versions():
    packages = {}
    for name in BENCHMARK_PACKAGES:
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    return packages


def benchmark_runtime():
    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "packages": _installed_versions(),
    }


def run_benchmark(dataset):
    """Fit on the training capture rows and score only the held-out rows."""
    model = fit_reference_forest(*training_arrays(dataset.train))
    probabilities = model.predict_proba(numeric_features(dataset.test.features))[:, 1]
    alerts = pd.Series(probabilities >= ALERT_THRESHOLD, index=dataset.test.labels.index)
    actual = dataset.test.labels.ne("BENIGN")
    by_capture = {}
    for capture in sorted(dataset.test.capture_ids.unique()):
        rows = dataset.test.capture_ids.eq(capture)
        by_capture[capture] = compare_detection_flags(actual[rows], alerts[rows])

    return {
        "schema_version": 1,
        "benchmark_version": BENCHMARK_VERSION,
        "dataset_version": dataset.dataset_version,
        "dataset_sha256": dataset.dataset_sha256,
        "split_version": dataset.split_version,
        "manifest_sha256": dataset.manifest_sha256,
        "runtime": benchmark_runtime(),
        "model": {
            "name": "RandomForestClassifier",
            "parameters": MODEL_PARAMETERS.copy(),
            "alert_threshold": ALERT_THRESHOLD,
            "alert_comparison": ">=",
            "positive_class": "ATTACK (any non-BENIGN label)",
        },
        "preprocessing": {
            "strategy": "median",
            "fit_split": "train",
            "feature_columns": list(dataset.feature_columns),
            "medians": model.named_steps["imputer"].statistics_.tolist(),
        },
        "train": split_counts(dataset.train),
        "test": split_counts(dataset.test),
        "held_out": {
            "overall": compare_detection_flags(actual, alerts),
            "by_capture": by_capture,
            "interval_method": "95% Wilson score intervals within capture flows",
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_BENCHMARK_MANIFEST)
    parser.add_argument("--verify", action="store_true", help="Compare with the bundled reference report.")
    parser.add_argument("--output", type=Path, help="Write the JSON report here instead of stdout.")
    args = parser.parse_args()
    try:
        report = run_benchmark(load_benchmark_dataset(args.manifest))
        if args.verify:
            expected = json.loads(REFERENCE_PATH.read_text(encoding="utf-8"))
            if report != expected:
                mismatches = sorted(
                    key for key in report.keys() | expected.keys()
                    if report.get(key) != expected.get(key)
                )
                raise ValueError(f"Reference mismatch in {', '.join(mismatches)}.")
            print("Benchmark matches the bundled reference.", file=sys.stderr)
        payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(payload, encoding="utf-8")
        else:
            print(payload, end="")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Benchmark failed: {exc}\n")


if __name__ == "__main__":
    main()
