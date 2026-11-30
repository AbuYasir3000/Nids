"""Fit the registered Phase 19 training contrasts using only train and calibration."""

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from .candidate_models import attack_scores, build_candidates, fit_candidate
from .select_operating_points import _digest, _pinned, calibrate_cutoff
from .train_candidates import DEFAULT_REFERENCE, _load_corpus_manifest, _peak_rss_bytes, _read_partition, _runtime
from .training_corpus import DEFAULT_PLAN, _VECTOR, _initialize, _qualification, _select_rows, _stream_into_index, _write_splits
from .training_flow_contract import FEATURE_COLUMNS, MEASURED_FEATURES


PLAN = DEFAULT_REFERENCE.with_name("phase19-experiments-v1.json")
ARM_REFERENCE = DEFAULT_REFERENCE.with_name("phase19-locked-arms-v1.reference.json")
SINGLE_SOURCE = "cic-ids2017-generated-flows"
TARGET_NAMES = ("benign", "attack")


def load_experiment(corpus_dir):
    plan_bytes = PLAN.read_bytes()
    plan = json.loads(plan_bytes)
    if plan["schema_version"] != 1 or plan["version"] != "netraids-phase19-experiments-v1":
        raise ValueError("Unsupported Phase 19 experiment plan.")
    protocol = _pinned(PLAN.with_name("evaluation-protocol-v1.json"), plan["evaluation_protocol_sha256"])
    selection = _pinned(
        PLAN.with_name("calibration-selection-v1.reference.json"), plan["calibration_selection_sha256"],
    )
    if selection["protocol_sha256"] != plan["evaluation_protocol_sha256"]:
        raise ValueError("Calibration thresholds disagree with the frozen evaluation protocol.")
    candidates = _pinned(PLAN.with_name("model-candidates-v1.reference.json"), protocol["candidate_receipt_sha256"])
    corpus_plan = _pinned(DEFAULT_PLAN, plan["corpus_plan_sha256"])
    corpus, digest = _load_corpus_manifest(Path(corpus_dir), DEFAULT_REFERENCE)
    if (digest != protocol["corpus_sha256"] or plan["corpus_plan_sha256"] != corpus["plan_sha256"]
            or plan["selection_seed"] != corpus_plan["selection_seed"]
            or candidates["corpus_manifest_sha256"] != digest):
        raise ValueError("Study inputs disagree with the frozen corpus.")
    for filename, expected in candidates["implementation_sha256"].items():
        if _digest(Path(__file__).with_name(filename).read_bytes()) != expected:
            raise ValueError(f"Candidate implementation fingerprint mismatch for {filename}.")

    arms = plan["arms"]
    full, half, single = (arms[name] for name in ("pooled_900k", "pooled_450k", "single_900k"))
    if (plan["architecture"] != "random_forest" or full != corpus_plan["training_quotas"]
            or set(half) != set(full) or set(single) != {SINGLE_SOURCE}
            or any(not (0 < 2 * half[source][target] == full[source][target])
                   for source in full for target in TARGET_NAMES)
            or any(single[SINGLE_SOURCE][target] != sum(part[target] for part in full.values())
                   for target in TARGET_NAMES)):
        raise ValueError("The study requires matched targets and an exact half-size pooled mixture.")
    return plan, _digest(plan_bytes), protocol, selection, candidates, corpus, corpus_plan


def _select_pooled_rows(values, targets, sources, classes, quota, seed):
    seed = seed.encode("utf-8") + b"\0"
    parts = []
    for dataset, quotas in quota.items():
        for target, name in enumerate(TARGET_NAMES):
            eligible = np.flatnonzero((sources == dataset) & (targets == target))
            budget = quotas[name]
            if len(eligible) < budget:
                raise ValueError(f"Insufficient pinned pooled rows for {dataset} {name} quota.")
            hashes = np.fromiter((
                hashlib.sha256(seed + _VECTOR.pack(*map(int, values[index, :len(MEASURED_FEATURES)]))
                               + classes[index].encode("utf-8")).digest()
                for index in eligible
            ), dtype="S32", count=len(eligible))
            order = np.argsort(hashes, kind="stable")
            parts.append(eligible[order[:budget]])
    return np.sort(np.concatenate(parts))


def _nested_pool(corpus_dir, corpus, plan):
    values, targets = _read_partition(corpus_dir, corpus, "train")
    with (corpus_dir / "train.csv").open("rb") as raw:
        if hashlib.file_digest(raw, "sha256").hexdigest() != corpus["splits"]["train"]["sha256"]:
            raise ValueError("Training provenance fingerprint mismatch.")
        raw.seek(0)
        provenance = pd.read_csv(raw, usecols=["dataset_id", "label"], dtype="string")
    sources, labels = provenance["dataset_id"].to_numpy(), provenance["label"].to_numpy()
    if len(sources) != len(targets) or not np.array_equal(labels != "BENIGN", targets == 1):
        raise ValueError("Training provenance and feature rows disagree.")
    positions = _select_pooled_rows(values, targets, sources, labels, plan["arms"]["pooled_450k"], plan["selection_seed"])
    counts = provenance.iloc[positions].groupby(["dataset_id", "label"], observed=True).size()
    classes = {}
    for (dataset, label), count in counts.items():
        classes.setdefault(dataset, {})[label] = int(count)
    return values[positions], targets[positions], {
        "rows": len(positions), "by_source_and_label": classes,
        "parent_training_sha256": corpus["splits"]["train"]["sha256"],
        "selected_parent_rows_sha256": _digest(np.asarray(positions, dtype="<u8").tobytes()),
    }


def _single_source(raw_dir, corpus_plan, study, staging):
    receipts = [item for item in _qualification(corpus_plan)
                if item["source"]["dataset_id"] == SINGLE_SOURCE
                and item["source"]["capture_group"] in corpus_plan["assignments"]["train"]]
    groups = sorted({receipt["source"]["capture_group"] for receipt in receipts})
    plan = {"assignments": {"train": groups}, "training_source_priority": [SINGLE_SOURCE],
            "training_quotas": study["arms"]["single_900k"], "selection_seed": study["selection_seed"]}
    with TemporaryDirectory(prefix="single-source-", dir=staging) as temporary:
        tmp = Path(temporary)
        db = sqlite3.connect(tmp / "dedup.sqlite")
        try:
            _initialize(db)
            sources = _stream_into_index(db, raw_dir, receipts, plan, 50_000)
            native, counts, ambiguity, achieved = _select_rows(db, plan)
            if achieved != plan["training_quotas"]:
                raise ValueError("Available single-source training rows are below the frozen quota.")
            splits = _write_splits(db, tmp)
        finally:
            db.close()
        values, targets = _read_partition(tmp, {"assignments": plan["assignments"], "splits": splits}, "train")
    return values, targets, {
        **splits["train"], "sources": sources, "training_recording_groups": groups,
        "native_record_audit": native["train"], "feature_vectors_with_both_binary_targets": ambiguity,
        "candidate_rows_after_deduplication": sum(sum(labels.values()) for labels in counts.values()),
    }


def _lock_arm(arm, batch, calibration, targets, budget, seed, plan_sha, output_dir):
    values, labels, provenance = batch
    candidate = next(item for item in build_candidates(seed) if item.id == "random_forest")
    start = perf_counter()
    fit = fit_candidate(candidate, values, labels)
    seconds = perf_counter() - start
    scores = attack_scores(candidate, calibration)
    cutoff = calibrate_cutoff(scores, targets, budget["numerator"], budget["denominator"])
    filename = f"{arm}.joblib"
    path = output_dir / filename
    joblib.dump({"candidate": candidate, "arm": arm, "plan_sha256": plan_sha, "training": provenance}, path, compress=3)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "training": provenance, "fit": fit, "cutoff": cutoff,
        "calibration_score_sha256": _digest(np.asarray(scores, dtype="<f8").tobytes()),
        "artifact": {"filename": filename, "size_bytes": path.stat().st_size, "sha256": digest},
        "resources": {"fit_seconds": seconds, "process_peak_rss_bytes": _peak_rss_bytes()},
    }


def prepare_arms(corpus_dir, raw_dir, output_dir):
    corpus_dir, raw_dir, output_dir = map(Path, (corpus_dir, raw_dir, output_dir))
    if output_dir.exists():
        raise FileExistsError(f"Arm directory already exists: {output_dir}")
    study, plan_sha, protocol, selection, candidates, corpus, corpus_plan = load_experiment(corpus_dir)
    seed = candidates["seed"]
    calibration, targets = _read_partition(corpus_dir, corpus, "calibration")
    budget = protocol["calibration"]["benign_false_alert_budget"]
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".phase19-", dir=output_dir.parent) as staged_dir:
        staged = Path(staged_dir) / "arms"
        staged.mkdir(mode=0o700)
        with threadpool_limits(limits=1):
            runtime = _runtime()
            for key in ("python", "os", "architecture", "packages"):
                if runtime[key] != candidates["runtime"][key]:
                    raise ValueError(f"Phase 19 fit runtime {key} differs from the Phase 17 runtime.")
            arms = {}
            for name, batch in (
                ("pooled_450k", lambda: _nested_pool(corpus_dir, corpus, study)),
                ("single_900k", lambda: _single_source(raw_dir, corpus_plan, study, Path(staged_dir))),
            ):
                arms[name] = _lock_arm(name, batch(), calibration, targets, budget, seed, plan_sha, staged)
            reference = candidates["candidates"][study["architecture"]]
            arms["pooled_900k"] = {
                "training": corpus["splits"]["train"], "fit": {
                    key: reference[key] for key in ("fit_rows", "fit_targets", "parameters", "preprocessing")
                },
                "cutoff": selection["results"][study["architecture"]]["cutoff"],
                "calibration_score_sha256": reference["calibration"]["score_sha256"],
                "artifact": reference["artifact"], "resources": reference["resources"],
            }
        record = {
            "schema_version": 1, "version": "netraids-phase19-locked-arms-v1", "experiment_plan_sha256": plan_sha,
            "protocol_sha256": study["evaluation_protocol_sha256"], "selection_sha256": study["calibration_selection_sha256"],
            "seed": seed, "feature_columns": list(FEATURE_COLUMNS),
            "fit_partitions": ["train"], "threshold_partition": "calibration", "runtime": runtime, "arms": arms,
        }
        (staged / "manifest.json").write_text(json.dumps(record, indent=2, sort_keys=True, allow_nan=False) + "\n")
        if output_dir.exists():
            raise FileExistsError(f"Arm directory already exists: {output_dir}")
        staged.rename(output_dir)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    options = parser.parse_args(argv)
    try:
        result = prepare_arms(options.corpus_dir, options.raw_dir, options.output_dir)
    except (OSError, ValueError, KeyError, sqlite3.Error) as error:
        parser.exit(1, f"Scaling-arm preparation failed: {error}\n")
    for arm, record in result["arms"].items():
        print(f"{arm}: {record['fit']['fit_rows']:,} fitted flows, locked calibration cutoff")
    print(f"Saved the arm lock to {options.output_dir / 'manifest.json'}.")


if __name__ == "__main__":
    main()
