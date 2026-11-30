"""Evaluate the frozen candidates and locked scaling arms on the development holdout."""

import argparse
from copy import deepcopy
import io
import json
from pathlib import Path
from time import perf_counter

import joblib
from threadpoolctl import threadpool_limits

from .candidate_models import Candidate, attack_scores
from .capture_group_intervals import paired_group_uncertainty
from .heldout_evaluation import load_development_matrix, measure_scored_population
from .prepare_scaling_arms import ARM_REFERENCE, PLAN, load_experiment
from .select_operating_points import _CONFIG_FIELDS, _confusion_tuple, _digest, load_verified_candidate
from .train_candidates import _runtime
from .training_corpus import _qualification


REFERENCE = PLAN.with_name("phase19-evaluation-v1.reference.json")
EXTERNAL_QUALIFICATION = PLAN.with_name("phase19-external-qualification-v1.json")
RC1_RECEIPT = PLAN.parents[1] / "release" / "independent-evaluation.json"
RC1_RECEIPT_SHA256 = "bad06ac2481fd4306ad581f37d56a7bcbafaa5019a2ffe2c97764a1ad10445c7"


def _stable_arm_lock(record):
    clean = deepcopy(record)
    for arm in clean["arms"].values():
        arm.pop("resources")
    return clean


def _load_scaling_models(arms_dir, plan_sha, plan, candidates, selection):
    expected_bytes = ARM_REFERENCE.read_bytes()
    expected = json.loads(expected_bytes)
    local = json.loads((arms_dir / "manifest.json").read_bytes())
    if (expected["version"] != "netraids-phase19-locked-arms-v1"
            or expected["experiment_plan_sha256"] != plan_sha
            or expected["protocol_sha256"] != plan["evaluation_protocol_sha256"]
            or expected["selection_sha256"] != plan["calibration_selection_sha256"]
            or _stable_arm_lock(local) != _stable_arm_lock(expected)):
        raise ValueError("Scaling arms or cutoffs differ from the pre-scoring lock.")
    architecture = plan["architecture"]
    full = expected["arms"]["pooled_900k"]
    if (full["artifact"] != candidates["candidates"][architecture]["artifact"]
            or full["cutoff"] != selection["results"][architecture]["cutoff"]):
        raise ValueError("Full pooled arm differs from the Phase 17 artifact or Phase 18 cutoff.")
    models = {}
    for arm in ("pooled_450k", "single_900k"):
        entry = expected["arms"][arm]
        artifact = entry["artifact"]
        filename = f"{arm}.joblib"
        if artifact["filename"] != filename:
            raise ValueError("Unexpected scaling artifact filename.")
        with (arms_dir / filename).open("rb") as stream:
            data = stream.read(artifact["size_bytes"] + 1)
        if len(data) != artifact["size_bytes"] or _digest(data) != artifact["sha256"]:
            raise ValueError(f"Scaling artifact fingerprint mismatch for {arm}.")
        bundle = joblib.load(io.BytesIO(data))
        candidate = bundle["candidate"]
        if (bundle["arm"] != arm or bundle["plan_sha256"] != plan_sha or bundle["training"] != entry["training"]
                or not isinstance(candidate, Candidate) or candidate.id != architecture):
            raise ValueError(f"Scaling artifact metadata mismatch for {arm}.")
        models[arm] = candidate
    return expected, _digest(expected_bytes), models


def _recorded_result(candidate, metrics_input, cutoff, artifact, training_resources, budget, minimum_recall):
    values, targets, metadata = metrics_input
    start = perf_counter()
    scores = attack_scores(candidate, values)
    scoring_seconds = perf_counter() - start
    metrics = measure_scored_population(scores, targets, metadata, cutoff)
    pooled = metrics["pooled"]
    allowed = pooled["negative_rows"] * budget["numerator"] // budget["denominator"]
    _, fp, _, _ = _confusion_tuple(pooled)
    return {
        **metrics, "cutoff": cutoff, "artifact": artifact,
        "fit_resources": training_resources, "scoring_seconds": scoring_seconds,
        "development_gate": {"allowed_benign_alerts": allowed, "false_alert_budget_met": fp <= allowed,
                             "recall_floor_met": pooled["attack_recall"] >= minimum_recall},
    }


def _group_counts(result):
    return {group: _confusion_tuple(metrics) for group, metrics in result["by_group"].items()}


def _contrast(pooled, comparator, settings, minimum_gain):
    uncertainty = paired_group_uncertainty(_group_counts(pooled), _group_counts(comparator), settings)
    delta = uncertainty["paired_attack_recall_gain"]["estimate"]
    cap_met = pooled["development_gate"]["false_alert_budget_met"] and comparator["development_gate"]["false_alert_budget_met"]
    return {
        "recall_gain": delta, "minimum_required_gain": minimum_gain,
        "observed_gain_met": None if minimum_gain is None else delta is not None and delta >= minimum_gain,
        "both_arms_meet_false_alert_cap": cap_met,
        "capture_uncertainty": uncertainty, "scope": "development diagnostic",
    }


def evaluate(corpus_dir, candidates_dir, arms_dir):
    plan, plan_sha, protocol, selection, candidate_receipt, corpus, corpus_plan = load_experiment(corpus_dir)
    external_bytes = EXTERNAL_QUALIFICATION.read_bytes()
    external = json.loads(external_bytes)
    if (external["candidate_id"] != protocol["holdouts"]["primary_external_candidate"]
            or external["status"] != "inconclusive_before_scoring" or external["rows_scored"] != 0):
        raise ValueError("External qualification disagrees with the frozen evaluation protocol.")
    baseline_bytes = RC1_RECEIPT.read_bytes()
    if _digest(baseline_bytes) != RC1_RECEIPT_SHA256:
        raise ValueError("The historical RC1 receipt fingerprint differs from the recorded evidence.")
    baseline = json.loads(baseline_bytes)

    settings = protocol["uncertainty"]["paired_group_bootstrap"]
    budget = protocol["calibration"]["benign_false_alert_budget"]
    minimum_recall = protocol["confirmation"]["minimum_attack_recall"]
    config = {key: candidate_receipt[key] for key in _CONFIG_FIELDS}
    development = {}
    arms = {}
    with threadpool_limits(limits=1):
        runtime = _runtime()
        for key in ("python", "os", "architecture", "packages"):
            if runtime[key] != candidate_receipt["runtime"][key]:
                raise ValueError(f"Phase 19 scoring runtime {key} differs from Phase 17.")
        lock, lock_sha, scaling = _load_scaling_models(Path(arms_dir), plan_sha, plan, candidate_receipt, selection)
        candidates = {name: load_verified_candidate(candidates_dir, name, entry, config)
                      for name, entry in candidate_receipt["candidates"].items()}
        inputs = load_development_matrix(corpus_dir, corpus)
        for name, candidate in candidates.items():
            spec = candidate_receipt["candidates"][name]
            cutoff = selection["results"][name]["cutoff"]
            development[name] = _recorded_result(candidate, inputs, cutoff, spec["artifact"],
                                                 spec["resources"], budget, minimum_recall)
        baseline_counts = _group_counts(development[protocol["calibration"]["baseline_id"]])
        for result in development.values():
            result["capture_uncertainty"] = paired_group_uncertainty(_group_counts(result), baseline_counts, settings)
        for name, candidate in scaling.items():
            spec = lock["arms"][name]
            arms[name] = _recorded_result(candidate, inputs, spec["cutoff"], spec["artifact"],
                                         spec["resources"], budget, minimum_recall)
    arms["pooled_900k"] = development[plan["architecture"]]

    contrasts = {}
    for name, pair in plan["contrasts"].items():
        minimum_gain = (
            protocol["confirmation"]["minimum_matched_size_attack_recall_gain"] if name == "matched_size" else None
        )
        result = _contrast(arms[pair["candidate"]], arms[pair["comparator"]], settings, minimum_gain)
        contrasts[name] = {**pair, **result}
    expected_files = [
        report for report in _qualification(corpus_plan)
        if report["source"]["capture_group"] in protocol["holdouts"]["development_recording_groups"]
    ]
    return {
        "schema_version": 1, "version": "netraids-phase19-evaluation-v1",
        "experiment_plan_sha256": plan_sha, "protocol_sha256": plan["evaluation_protocol_sha256"],
        "calibration_selection_sha256": plan["calibration_selection_sha256"], "arm_lock_sha256": lock_sha,
        "phase18_nominee": selection["nominee"], "promotion_status": "pending_independent_confirmation",
        "development_testbed": {
            "scope": protocol["holdouts"]["development_scope"], "name": "CIC-IDS2017",
            "recording_groups": protocol["holdouts"]["development_recording_groups"],
            "receipt": corpus["splits"]["development_test"],
            "coverage": [{
                "capture_id": row["source"]["capture_id"], "input_rows": row["rows_seen"],
                "scored_rows": row["accepted_rows"], "excluded_by_reason": row["excluded_by_reason"],
            } for row in expected_files],
            "candidates": development,
        },
        "scaling_experiment": {"architecture": plan["architecture"], "arms": arms, "contrasts": contrasts},
        "external": {"qualification_sha256": _digest(external_bytes), **external},
        "rc1_context": {
            "scope": "Historical external benchmark on ASEADOS-SDN-IoT with different input schema and known evaluation history.",
            "same_population_comparison": "unavailable",
            "reason": "RC1 training overlaps the CIC-IDS2017 source population. TRUST Lab failed independent admission.",
            "source_receipt": "release/independent-evaluation.json", "source_receipt_sha256": RC1_RECEIPT_SHA256,
            "dataset_id": baseline["dataset"]["id"], "dataset_sha256": baseline["dataset"]["sha256"],
            "learned_signals": {name: {key: metrics[key] for key in (
                "evaluated_rows", "confusion_matrix", "attack_recall", "benign_false_positive_rate",
            )} for name, metrics in baseline["deployment_signals"].items()},
        },
    }


def _without_scoring_time(report):
    stable = deepcopy(report)
    for entries in (stable["development_testbed"]["candidates"], stable["scaling_experiment"]["arms"]):
        for result in entries.values():
            result.pop("scoring_seconds", None)
    return stable


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument("--candidates-dir", type=Path, required=True)
    parser.add_argument("--arms-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify", action="store_true", help="verify all reference results except scoring time")
    options = parser.parse_args(argv)
    try:
        report = evaluate(options.corpus_dir, options.candidates_dir, options.arms_dir)
        if options.verify:
            if _without_scoring_time(report) != _without_scoring_time(json.loads(REFERENCE.read_bytes())):
                raise ValueError("Phase 19 evaluation differs from the frozen result.")
            print("Phase 19 evaluation matches the frozen reference.")
        if options.output:
            with options.output.open("x", encoding="utf-8") as output:
                output.write(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")
        if not options.verify and options.output is None:
            print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Phase 19 evaluation failed: {error}\n")


if __name__ == "__main__":
    main()
