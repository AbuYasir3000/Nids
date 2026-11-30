"""Freeze and verify the Phase 23 research snapshot and its trusted model inputs."""

import argparse
import json
from pathlib import Path

from scripts.freeze_release import (
    RESEARCH_PROFILE,
    ROOT,
    _file_drift,
    _fingerprint,
    _regular_file,
    _write_manifest,
    build_manifest,
    verify_manifest,
    write_file_bundle,
    write_source_bundle,
)


RELEASE = "netraids-phase23-v1"
CORPUS = "data/processed/netraids-corpus-v1"
CANDIDATES = "data/processed/netraids-candidates-v1"
ARMS = "data/processed/netraids-phase19-arms-v1"
SHADOW = "data/processed/netraids-serving-v1/boosted_trees"


def _required_file(root, relative):
    path = _regular_file(root, relative)
    if path is None:
        raise ValueError(f"Missing research release input: {relative}")
    return path


def _record(root, relative, expected=None):
    fingerprint = _fingerprint(_required_file(root, relative))
    if expected is not None and any(fingerprint[key] != expected[key] for key in fingerprint):
        raise ValueError(f"Research release fingerprint differs: {relative}")
    return {"path": relative, **fingerprint}


def _json(root, relative):
    return json.loads(_required_file(root, relative).read_bytes())


def _model_records(root, legacy):
    historical = _json(root, "release/manifest.json")["models"]
    if legacy != historical:
        raise ValueError("The deployed model inventory differs from the trusted RC1 artifacts.")
    models = [_record(root, f"models/{model['filename']}", model) for model in legacy["files"]]

    groups = (
        (CANDIDATES, "benchmarks/model-candidates-v1.reference.json", "candidates",
         ("always_benign", "boosted_trees", "deep_learning", "isolation_forest", "linear_regression", "logistic_regression", "random_forest")),
        (ARMS, "benchmarks/phase19-locked-arms-v1.reference.json", "arms", ("pooled_450k", "single_900k")),
    )
    for directory, reference, key, ids in groups:
        models.append(_record(root, f"{directory}/manifest.json", _record(root, reference)))
        members = _json(root, reference)[key]
        models.extend(_record(root, f"{directory}/{name}.joblib", members[name]["artifact"]) for name in ids)

    bundle = _json(root, f"{SHADOW}/manifest.json")
    candidates = _json(root, "benchmarks/model-candidates-v1.reference.json")
    selection = _json(root, "benchmarks/calibration-selection-v1.reference.json")["results"]["boosted_trees"]
    candidate = candidates["candidates"]["boosted_trees"]
    if (bundle["candidate_id"] != "boosted_trees"
            or any(bundle["artifact"][key] != candidate["artifact"][key] for key in ("filename", "size_bytes", "sha256"))
            or bundle["cutoff"] != selection["cutoff"]["threshold"]
            or bundle["comparison"] != selection["cutoff"]["comparison"]
            or bundle["feature_columns"] != candidates["feature_columns"]
            or bundle["runtime_packages"] != candidates["runtime"]["packages"]
            or bundle["preprocessing"] != candidate["preprocessing"]):
        raise ValueError("The optional shadow package disagrees with the locked candidate and cutoff.")
    models.extend((
        _record(root, f"{SHADOW}/boosted_trees.joblib", candidate["artifact"]),
        _record(root, f"{SHADOW}/feature-contract.json", _record(root, "benchmarks/shared-flow-contract-v1.json")),
        _record(root, f"{SHADOW}/manifest.json"),
    ))
    return sorted(models, key=lambda item: item["path"])


def _corpus_records(root, verify=False):
    reference = "benchmarks/training-corpus-v1.reference.json"
    manifest_path = f"{CORPUS}/manifest.json"
    expected = {**_record(root, reference), "path": manifest_path}
    if verify:
        _record(root, manifest_path, expected)
    records = [expected]
    splits = _json(root, reference)["splits"]
    for split in ("train", "calibration", "development_test"):
        receipt = splits[split]
        filename = f"{CORPUS}/{split}.csv"
        if verify:
            _record(root, filename, receipt)
        records.append({"path": filename, **{key: receipt[key] for key in ("size_bytes", "sha256", "rows")}})
    return records


def _research_inventory(root, legacy, *, verify_corpus):
    evaluation = _json(root, "benchmarks/phase19-evaluation-v1.reference.json")
    return {
        "release": RELEASE,
        "scope": "development_reproduction_and_deployment_demonstration",
        "model_files": _model_records(root, legacy),
        "corpus_files": _corpus_records(root, verify=verify_corpus),
        "development_rows": evaluation["development_testbed"]["receipt"]["rows"],
        "calibration_nominee": evaluation["phase18_nominee"],
        "independent_status": evaluation["external"]["status"],
        "independent_rows_scored": evaluation["external"]["rows_scored"],
        "promotion_status": evaluation["promotion_status"],
    }


def freeze(root, destination):
    outputs = (destination / "manifest.json", destination / f"{RELEASE}-source.tar.gz",
               destination / f"{RELEASE}-models.tar.gz")
    if any(path.exists() for path in outputs):
        raise FileExistsError("Release outputs already exist. Choose a new destination.")
    manifest = build_manifest(root, models_dir=root / "models", deployment_target="research-snapshot", profile=RESEARCH_PROFILE)
    manifest["research"] = _research_inventory(root, manifest["models"], verify_corpus=True)
    created = []
    try:
        _write_manifest(outputs[0], manifest)
        created.append(outputs[0])
        write_source_bundle(outputs[1], root, outputs[0].read_bytes(), manifest)
        created.append(outputs[1])
        write_file_bundle(outputs[2], root, manifest["research"]["model_files"], mode=0o600)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return manifest


def verify(root, manifest, *, with_corpus=False):
    if manifest.get("source", {}).get("profile") != RESEARCH_PROFILE:
        raise ValueError("Expected a Phase 23 research snapshot manifest.")
    issues = verify_manifest(root, manifest, models_dir=root / "models")
    if issues:
        raise ValueError("\n".join(issues))
    expected = _research_inventory(root, manifest["models"], verify_corpus=with_corpus)
    issues = _file_drift(manifest["research"]["model_files"], expected["model_files"], "path")
    if issues:
        raise ValueError("\n".join(issues))
    if manifest["research"] != expected:
        raise ValueError("Research release data or evaluation provenance differs from the manifest.")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    package = commands.add_parser("freeze", help="write source and private model archives")
    package.add_argument("--destination", type=Path, required=True)
    check = commands.add_parser("verify", help="verify the extracted source and model files")
    check.add_argument("--manifest", type=Path, required=True)
    check.add_argument("--with-corpus", action="store_true", help="also hash the local normalized split files")
    args = parser.parse_args(argv)
    try:
        if args.command == "freeze":
            manifest = freeze(ROOT, args.destination)
        else:
            manifest = verify(ROOT, json.loads(args.manifest.read_bytes()), with_corpus=args.with_corpus)
        print(f"{RELEASE} source tree {manifest['source']['tree_sha256']}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
