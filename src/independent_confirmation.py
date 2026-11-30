"""Score a locked calibration nominee on an admitted independent recording population."""

import argparse
import hashlib
import json
import os
from pathlib import Path

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from .heldout_evaluation import _validate_population, measure_scored_population
from .serving_bundle import ServingCatalog
from .serving_qualification import _ADMISSION_CHECKS, _BINDINGS, _calibration_matches, _digest, promotion_qualification
from .training_flow_contract import FEATURE_COLUMNS, MEASURED_FEATURES, _measurement_checks, _measurement_features


_PROVENANCE = ("dataset_id", "capture_id", "capture_group", "label")
_COUNTS = ("benign", "attack")
_CONFIRMATION_VERSION = "netraids-phase19-independent-confirmation-v1"


def _reviewed_admission(path, expected, protocol, fingerprints):
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Independent admission receipt fingerprint differs from its reviewed SHA-256.")
    receipt = json.loads(raw)
    testbed = protocol["holdouts"]["primary_external_candidate"]
    if (receipt["schema_version"] != 1 or receipt["testbed_id"] != testbed
            or any(receipt.get(key) != fingerprints[key] for key in ("contract_sha256", "protocol_sha256", "selection_sha256"))):
        raise ValueError("The admission receipt is bound to a different testbed, contract, or selection.")
    if (any(receipt["admission"].get(check) is not True for check in _ADMISSION_CHECKS)
            or receipt["unresolved_subgroups"] != []):
        raise ValueError("The independent testbed has unresolved admission or subgroup checks.")
    sources = receipt["source_sha256"]
    if (not sources or any(not name.strip() or not _digest(value) for name, value in sources.items())
            or not _digest(receipt["matrix_sha256"])):
        raise ValueError("The admission receipt must identify exact sources and a normalized matrix by SHA-256.")

    expected_groups = receipt["recording_groups"]
    calibration = protocol["calibration"]["recording_groups"]
    development = protocol["holdouts"]["development_recording_groups"]
    if set(expected_groups) & (set(calibration) | set(development)):
        raise ValueError("Independent recording groups overlap the registered calibration or development test.")
    rows = 0
    for group, counts in expected_groups.items():
        if (not group or group != group.strip() or set(counts) != set(_COUNTS)
                or any(type(count) is not int or count < 0 for count in counts.values()) or sum(counts.values()) == 0):
            raise ValueError("Each original recording group needs positive support and nonnegative class counts.")
        rows += sum(counts.values())
    settings = protocol["uncertainty"]["paired_group_bootstrap"]
    if (len(expected_groups) < settings["minimum_groups"]
            or any(sum(counts[label] > 0 for counts in expected_groups.values()) < settings[f"minimum_{label}_bearing_groups"]
                   for label in _COUNTS)):
        raise ValueError("The admission receipt has too few independent groups or class-bearing recording groups.")
    if type(receipt["matrix_rows"]) is not int or receipt["matrix_rows"] != rows:
        raise ValueError("The admission receipt's original recording counts do not cover the full matrix.")
    return receipt


def _admitted_matrix(path, receipt):
    columns = [*_PROVENANCE, "target", "source_row", *FEATURE_COLUMNS]
    with Path(path).open("rb") as source:
        initial = os.fstat(source.fileno())
        if hashlib.file_digest(source, "sha256").hexdigest() != receipt["matrix_sha256"]:
            raise ValueError("The normalized independent matrix fingerprint differs from the admission receipt.")
        source.seek(0)
        frame = pd.read_csv(
            source, usecols=columns, nrows=receipt["matrix_rows"] + 1,
            dtype={**dict.fromkeys(_PROVENANCE, "string"), **dict.fromkeys(FEATURE_COLUMNS, "float64"),
                   "target": "int64", "source_row": "int64"},
        )
        final = os.fstat(source.fileno())
        if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
            final.st_size, final.st_mtime_ns, final.st_ctime_ns
        ):
            raise ValueError("The independent matrix changed while it was read.")
    labels = frame["label"]
    targets = frame["target"].to_numpy()
    _validate_population(targets, frame, _PROVENANCE)
    if (len(frame) != receipt["matrix_rows"] or not frame["dataset_id"].eq(receipt["testbed_id"]).all()
            or not frame["source_row"].gt(0).all() or frame.duplicated(["capture_id", "source_row"]).any()
            or not labels.eq(labels.str.strip()).all() or labels.eq("").any()
            or (labels.str.upper().eq("BENIGN") & labels.ne("BENIGN")).any()):
        raise ValueError("The independent matrix does not preserve the admitted population and source rows.")

    counts_by_group = frame.groupby("capture_group", observed=True)["target"].agg(["count", "sum"])
    groups = {group: {"benign": int(total - attacks), "attack": int(attacks)}
              for group, total, attacks in counts_by_group.itertuples()}
    if groups != receipt["recording_groups"]:
        raise ValueError("The independent matrix class counts differ from the admitted original recordings.")

    measured, valid, inconsistent = _measurement_checks(frame)
    if not valid.to_numpy().all() or inconsistent.any():
        raise ValueError("The independent matrix contains invalid flow measurements.")
    features = _measurement_features(measured)
    rate_columns = list(FEATURE_COLUMNS[len(MEASURED_FEATURES):])
    if not np.allclose(features[rate_columns], frame[rate_columns], rtol=1e-12, atol=0, equal_nan=True):
        raise ValueError("The independent matrix rates do not match the shared flow contract.")
    return features, targets, frame


def confirm_candidate(catalog, *, admission_path, admission_sha256, matrix_path):
    """Return aggregate evidence for one frozen nominee, leaving reference files untouched."""
    protocol, selection, fingerprints = catalog.protocol, catalog.selection, catalog.fingerprints
    candidate_id = selection["nominee"]
    if candidate_id is None:
        raise ValueError("The frozen Phase 18 selection has no nominee for independent confirmation.")
    if selection["selection_status"] != "nominated" or candidate_id not in protocol["calibration"]["candidate_ids"]:
        raise ValueError("Independent confirmation requires an eligible frozen calibration nominee.")
    identity = catalog.identity(candidate_id)
    cutoff = identity["cutoff"]
    if identity["comparison"] != ">" or not _calibration_matches(candidate_id, identity["sha256"], cutoff, protocol, selection):
        raise ValueError("The nominee's artifact and calibration cutoff do not meet the frozen selection requirements.")

    receipt = _reviewed_admission(admission_path, admission_sha256, protocol, fingerprints)
    features, targets, metadata = _admitted_matrix(matrix_path, receipt)
    bundle = catalog.load(candidate_id)
    with threadpool_limits(limits=1):
        scores = bundle.score(features).to_numpy(dtype="float64")
    measured = measure_scored_population(scores, targets, metadata, {"comparison": ">", "threshold": cutoff})
    group_counts = {}
    for group, item in measured["by_group"].items():
        (tn, fp), (fn, tp) = item["confusion_matrix"]
        group_counts[group] = [tn, fp, fn, tp]
    report = {
        "schema_version": 1, "version": _CONFIRMATION_VERSION,
        "protocol_sha256": fingerprints["protocol_sha256"], "calibration_selection_sha256": fingerprints["selection_sha256"],
        "phase18_nominee": candidate_id, "promotion_status": "independent_confirmation_complete",
        "external": {
            "candidate_id": receipt["testbed_id"], "status": "confirmed", "rows_scored": len(features),
            "qualification_sha256": admission_sha256,
            "confirmation": {
                **{key: fingerprints[key] for key in _BINDINGS},
                **{key: receipt[key] for key in ("source_sha256", "matrix_sha256", "admission", "unresolved_subgroups")},
                "candidate_id": candidate_id, "artifact_sha256": identity["sha256"],
                "cutoff": cutoff, "comparison": ">", "score_sha256": measured["pooled"]["score_sha256"],
                "eligible_rows": len(features), "recording_confusion_counts": group_counts,
            },
            "metrics": measured,
        },
    }
    gate = promotion_qualification(
        candidate_id, artifact_sha256=identity["sha256"], cutoff=cutoff, protocol=protocol,
        selection=selection, evaluation=report, fingerprints=fingerprints,
    )
    report["external"]["qualification_result"] = gate
    if not gate["eligible"]:
        report["promotion_status"] = "independent_confirmation_unsatisfied"
        report["external"]["status"] = "threshold_requirements_not_met"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--admission", type=Path, required=True)
    parser.add_argument("--admission-sha256", required=True)
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="write a new aggregate receipt")
    options = parser.parse_args(argv)
    try:
        report = confirm_candidate(
            ServingCatalog(options.bundle_dir), admission_path=options.admission,
            admission_sha256=options.admission_sha256, matrix_path=options.matrix,
        )
        encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
        with options.output.open("x", encoding="utf-8") as output:
            output.write(encoded)
        print(report["external"]["qualification_result"]["reason"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Independent confirmation did not run: {error}\n")


if __name__ == "__main__":
    main()
