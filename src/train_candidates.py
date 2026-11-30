"""Fit Phase 17 research candidates and audit their fixed calibration results."""

import argparse
import hashlib
from importlib.metadata import version
from itertools import combinations
import json
import os
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from time import perf_counter
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score
from threadpoolctl import threadpool_info, threadpool_limits

from .candidate_models import attack_scores, build_candidates, fit_candidate
from .evaluation_metrics import summarize_confusion_counts, wilson_interval
from .training_flow_contract import CONTRACT_BYTES, FEATURE_COLUMNS, MEASURED_FEATURES

try:
    import resource
except ImportError:
    resource = None


DEFAULT_REFERENCE = Path(__file__).resolve().parents[1] / "benchmarks" / "training-corpus-v1.reference.json"
DEFAULT_SEED = 409
ALLOWED_PARTITIONS = ("train", "calibration")
_SOURCE_COLUMNS = ("dataset_id", "capture_group", "label", "target")
_PACKAGES = ("numpy", "pandas", "scikit-learn", "scipy", "joblib", "threadpoolctl")


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _load_corpus_manifest(corpus_dir, reference_path):
    manifest_bytes = (corpus_dir / "manifest.json").read_bytes()
    if manifest_bytes != Path(reference_path).read_bytes():
        raise ValueError("Corpus manifest does not match the frozen Phase 16 reference.")
    manifest = json.loads(manifest_bytes)
    if (
        manifest["schema_version"] != 1 or manifest["version"] != "netraids-training-corpus-v1"
        or manifest["feature_columns"] != list(FEATURE_COLUMNS)
        or manifest["contract_sha256"] != _sha256(CONTRACT_BYTES)
    ):
        raise ValueError("Corpus manifest has an incompatible version or shared feature contract.")
    groups = [set(manifest["assignments"][name]) for name in (*ALLOWED_PARTITIONS, "development_test")]
    if not all(groups) or any(left & right for left, right in combinations(groups, 2)):
        raise ValueError("Training, calibration, and development test require disjoint recording groups.")
    return manifest, _sha256(manifest_bytes)


def _read_partition(corpus_dir, manifest, partition):
    expected = manifest["splits"][partition]
    filename = f"{partition}.csv"
    if expected["filename"] != filename:
        raise ValueError(f"The {partition} receipt must name {filename}.")
    path = corpus_dir / filename
    with path.open("rb") as raw:
        initial = os.fstat(raw.fileno())
        if initial.st_size != expected["size_bytes"] or hashlib.file_digest(raw, "sha256").hexdigest() != expected["sha256"]:
            raise ValueError(f"The {partition} file fingerprint differs from the Phase 16 receipt.")
        raw.seek(0)
        frame = pd.read_csv(
            raw, usecols=[*FEATURE_COLUMNS, *_SOURCE_COLUMNS],
            dtype={**dict.fromkeys(FEATURE_COLUMNS, "float64"), "target": "int64",
                   **dict.fromkeys(_SOURCE_COLUMNS[:-1], "string")},
        )
        final = os.fstat(raw.fileno())
        if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
            final.st_size, final.st_mtime_ns, final.st_ctime_ns
        ):
            raise ValueError(f"The {partition} CSV changed while it was read.")

    groups = set(frame["capture_group"].dropna().unique())
    if len(frame) != expected["rows"] or groups != set(manifest["assignments"][partition]):
        raise ValueError(f"The {partition} row count or recording groups differ from the receipt.")
    labels = frame["label"]
    targets = frame["target"].to_numpy()
    if (frame[list(_SOURCE_COLUMNS[:-1])].isna().any().any() or set(np.unique(targets)) != {0, 1}
            or not np.array_equal(labels.ne("BENIGN").to_numpy(dtype=bool), targets == 1)):
        raise ValueError(f"The {partition} file needs valid provenance and consistent binary labels.")
    counts = {}
    for (dataset, label), count in frame.groupby(["dataset_id", "label"], observed=True).size().items():
        counts.setdefault(dataset, {})[label] = int(count)
    if counts != expected["by_source_and_label"]:
        raise ValueError(f"The {partition} source and label counts differ from the receipt.")

    values = np.ascontiguousarray(frame[list(FEATURE_COLUMNS)].to_numpy(dtype="float64"))
    if np.any(np.isinf(values)) or np.any(values < 0) or np.any(np.isnan(values[:, :len(MEASURED_FEATURES)])):
        raise ValueError(f"The {partition} matrix contains invalid measurements.")
    return values, targets


def _default_alerts(candidate, scores):
    if candidate.comparison == ">":
        return scores > candidate.default_threshold
    return scores >= candidate.default_threshold


def _calibration_summary(candidate, scores, targets):
    alerts = _default_alerts(candidate, scores)
    attacks = targets == 1
    tp, fp = int((alerts & attacks).sum()), int((alerts & ~attacks).sum())
    fn, tn = int(attacks.sum()) - tp, int((~attacks).sum()) - fp
    counts = summarize_confusion_counts(tn, fp, fn, tp)
    f1_denominator = 2 * tp + fp + fn
    percentiles = np.quantile(scores, [0, 0.5, 0.95, 0.99, 1])
    return {
        **counts,
        "scored_rows": len(scores), "positive_rows": tp + fn, "negative_rows": tn + fp,
        "accuracy": (tn + tp) / len(scores), "accuracy_interval_95": wilson_interval(tn + tp, len(scores)),
        "balanced_accuracy": (tp / (tp + fn) + tn / (tn + fp)) / 2,
        "attack_f1": 2 * tp / f1_denominator if f1_denominator else None,
        "roc_auc": float(roc_auc_score(targets, scores)),
        "average_precision": float(average_precision_score(targets, scores)),
        "score_quantiles": {name: float(value) for name, value in zip(
            ("minimum", "median", "p95", "p99", "maximum"), percentiles, strict=True
        )},
        "score_sha256": _sha256(np.asarray(scores, dtype="<f8").tobytes()),
    }


def _peak_rss_bytes():
    if resource is None:
        return None
    maximum = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return maximum if platform.system() == "Darwin" else maximum * 1024


def _runtime():
    return {
        "python": platform.python_version(), "os": platform.system(), "architecture": platform.machine(),
        "packages": {package: version(package) for package in _PACKAGES},
        "requested_thread_limit": 1,
        "apple_accelerate_environment_limit": os.getenv("VECLIB_MAXIMUM_THREADS"),
        "loky_environment_cpu_limit": os.getenv("LOKY_MAX_CPU_COUNT"),
        "detected_threadpools": [
            {key: pool[key] for key in ("user_api", "internal_api", "num_threads", "version") if key in pool}
            for pool in threadpool_info()
        ],
    }


def _artifact(candidate, fit, config, calibration_values, destination):
    path = destination / f"{candidate.id}.joblib"
    joblib.dump({
        "schema_version": 1, "scope": "phase17-research-candidate", "candidate": candidate,
        "configuration": config, "fit": fit,
    }, path, compress=3)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        # This file was just generated inside the private staging directory.
        restored = joblib.load(stream)
    fixture = calibration_values[:2048]
    expected = attack_scores(candidate, fixture)
    if not np.array_equal(expected, attack_scores(restored["candidate"], fixture)):
        raise ValueError(f"Reloaded artifact for {candidate.id} changed its calibration fixture scores.")
    return {
        "filename": path.name, "sha256": digest, "size_bytes": path.stat().st_size,
        "reload_fixture_rows": len(fixture),
    }


def train_candidates(corpus_dir, output_dir, *, reference_path=DEFAULT_REFERENCE, seed=DEFAULT_SEED):
    """Fit solely on train.csv, inspect the calibration CSV, and save research bundles."""
    corpus_dir, output_dir = Path(corpus_dir), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError(f"Output directory already exists: {output_dir}")
    manifest, manifest_sha = _load_corpus_manifest(corpus_dir, reference_path)
    train_values, train_targets = _read_partition(corpus_dir, manifest, "train")
    calibration_values, calibration_targets = _read_partition(corpus_dir, manifest, "calibration")
    inputs = {name: manifest["splits"][name] for name in ALLOWED_PARTITIONS}
    config = {
        "seed": seed, "feature_columns": list(FEATURE_COLUMNS), "contract_sha256": manifest["contract_sha256"],
        "corpus_manifest_sha256": manifest_sha, "training_csv_sha256": inputs["train"]["sha256"],
        "implementation_sha256": {
            name: _sha256(Path(__file__).with_name(name).read_bytes())
            for name in ("candidate_models.py", "train_candidates.py")
        },
    }

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".netra-candidates-", dir=output_dir.parent) as staging:
        staged = Path(staging) / "candidates"
        staged.mkdir(mode=0o700)
        summaries = {}
        with threadpool_limits(limits=1):
            runtime = _runtime()
            for candidate in build_candidates(seed):
                start = perf_counter()
                with warnings.catch_warnings(record=True) as captured:
                    warnings.simplefilter("always")
                    fit = fit_candidate(candidate, train_values, train_targets)
                fit_seconds = perf_counter() - start
                start = perf_counter()
                scores = attack_scores(candidate, calibration_values)
                score_seconds = perf_counter() - start
                calibration = _calibration_summary(candidate, scores, calibration_targets)
                artifact = _artifact(candidate, fit, config, calibration_values, staged)
                summaries[candidate.id] = {
                    **fit,
                    "cohort": candidate.cohort, "score_kind": candidate.score_kind,
                    "calibration": calibration, "artifact": artifact,
                    "warnings": sorted({entry.category.__name__ for entry in captured}),
                    "resources": {
                        "fit_seconds": fit_seconds, "calibration_score_seconds": score_seconds,
                        "process_peak_rss_bytes_through_candidate": _peak_rss_bytes(),
                    },
                }
        report = {
            "schema_version": 1, "version": "netraids-phase17-candidates-v1", "scope": "calibration_diagnostics",
            **config, "inputs": inputs,
            "groups": {name: manifest["assignments"][name] for name in ALLOWED_PARTITIONS},
            "unopened_partitions": ["development_test"],
            "sealed_recording_families": manifest.get("sealed_recording_families", []),
            "runtime": runtime,
            "candidates": summaries,
        }
        (staged / "manifest.json").write_text(
            json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8",
        )
        if output_dir.exists():
            raise FileExistsError(f"Output directory already exists: {output_dir}")
        staged.rename(output_dir)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    options = parser.parse_args(argv)
    try:
        report = train_candidates(options.corpus_dir, options.output_dir)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Research candidate training failed: {error}\n")
    for candidate, summary in report["candidates"].items():
        calibration = summary["calibration"]
        print(f"{candidate:22s} fit {summary['fit_rows']:>9,} "
              f"recall {calibration['attack_recall']:>8.3%}  "
              f"benign false-alert rate {calibration['benign_false_positive_rate']:>8.3%}")
    print(f"Saved calibration diagnostics and research artifacts to {options.output_dir}.")


if __name__ == "__main__":
    main()
