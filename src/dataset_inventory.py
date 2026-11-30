"""Check the Phase 14 dataset inventory without downloading or scoring flows."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INVENTORY = ROOT / "benchmarks" / "dataset-inventory-v1.json"
ROLES = {"development", "reserved_test", "regression", "deferred"}


def _read(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def _positive_count(value):
    return type(value) is int and value > 0


def _check_baseline(baseline):
    deployed = baseline["deployed_forest"]
    artifact = deployed["artifact"]
    if Path(artifact).name != artifact or not artifact.endswith(".joblib") or not re.fullmatch(
        r"[0-9a-f]{64}", deployed["sha256"]
    ):
        raise ValueError("The deployed baseline needs an artifact filename and SHA-256.")

    phase5 = _read(ROOT / "benchmarks" / "cicids2017-v1.reference.json")
    if baseline["phase5_fit_rows"] != phase5["train"]["rows"]:
        raise ValueError("The Phase 5 baseline count differs from its frozen reference.")

    fit_rows = deployed["fit_rows"]
    if not _positive_count(fit_rows) or baseline["target"] != {
        "min_multiplier": 5, "max_multiplier": 6,
        "min_training_rows": 5 * fit_rows, "max_training_rows": 6 * fit_rows,
    }:
        raise ValueError("The target must be 5–6× the deployed forest's fitted row count.")


def _check_url(value, description):
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username is not None:
        raise ValueError(f"{description} requires a public HTTPS citation without embedded credentials.")


def _check_source(source):
    dataset_id = source["id"]
    for key in ("id", "name", "publisher", "version", "schema", "grouping", "decision"):
        if not source[key].strip():
            raise ValueError(f"Dataset {dataset_id!r} needs {key}.")

    population = source["population"]
    if (population["count"] is None and source["role"] != "deferred") or (
        population["count"] is not None and not _positive_count(population["count"])
    ):
        raise ValueError(f"Dataset {dataset_id!r} needs a positive proposed population or a deferred decision.")
    if not population["unit"].strip() or not population["basis"].strip():
        raise ValueError(f"Dataset {dataset_id!r} needs a population unit and its evidence basis.")

    acquisition = source["acquisition"]
    reuse = source["reuse"]
    for field, url in (("source", acquisition["url"]), ("reuse terms", reuse["url"]),
                       ("citation", source["citation"])):
        _check_url(url, f"{dataset_id} {field}")
    if not acquisition["variant"].strip() or not reuse["summary"].strip():
        raise ValueError(f"Dataset {dataset_id!r} needs acquisition details and a reuse decision.")
    if reuse["status"] not in {"attribution", "unclear"}:
        raise ValueError(f"Dataset {dataset_id!r} has an unsupported reuse decision.")

    if "objects" in acquisition:
        sizes = {}
        for item in acquisition["objects"]:
            filename, size = item["filename"], item["size_bytes"]
            if filename in sizes or Path(filename).name != filename or not filename.endswith(".csv"):
                raise ValueError(f"Dataset {dataset_id!r} has a duplicate or invalid CSV object name.")
            if not _positive_count(size):
                raise ValueError(f"Dataset {dataset_id!r} has an invalid byte size for {filename}.")
            sizes[filename] = size
        if not sizes or sum(sizes.values()) != acquisition["listed_total_bytes"]:
            raise ValueError(f"Dataset {dataset_id!r} object sizes do not add up to the listed total.")


def load_inventory(path=DEFAULT_INVENTORY):
    inventory = _read(Path(path))
    if inventory["schema_version"] != 1:
        raise ValueError("Unsupported dataset inventory schema version.")
    _check_baseline(inventory["baseline"])

    sources = {}
    assignments = {}
    roles = set()
    for source in inventory["datasets"]:
        _check_source(source)
        dataset_id, role = source["id"], source["role"]
        if dataset_id in sources or role not in ROLES:
            raise ValueError(f"Dataset {dataset_id!r} has a duplicate ID or invalid role.")
        sources[dataset_id] = source
        roles.add(role)

        families = source["recording_families"]
        if not isinstance(families, list) or not families or not all(
            isinstance(family, str) and family and family.strip() == family for family in families
        ) or len(set(families)) != len(families):
            raise ValueError(f"Dataset {dataset_id!r} needs distinct, non-empty recording families.")
        if role != "deferred":
            for family in families:
                previous = assignments.get(family)
                if previous is not None:
                    raise ValueError(f"Recording family {family!r} is already assigned to {previous!r}.")
                assignments[family] = dataset_id

    if not {"development", "reserved_test", "regression"}.issubset(roles):
        raise ValueError("Include development sources, a reserved test, and the historical regression source.")
    regression = _read(ROOT / "benchmarks" / "independent-release-v1.json")
    historical = sources[regression["id"]]
    if historical["role"] != "regression" or historical["population"]["count"] != regression["total_flows"] or (
        historical["acquisition"]["url"] != regression["source_url"]
    ):
        raise ValueError("The historical regression record differs from the frozen independent release.")
    return inventory


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--source", help="show the full record and acquisition details for a source ID")
    parser.add_argument("--baseline-model", type=Path, help="verify the SHA-256 of a local RC1 baseline model")
    options = parser.parse_args(argv)

    try:
        inventory = load_inventory(options.manifest)
        baseline = inventory["baseline"]["deployed_forest"]
        if options.baseline_model is not None:
            with options.baseline_model.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != baseline["sha256"]:
                    raise ValueError("The local baseline model SHA-256 differs from the frozen RC1 artifact.")
        if options.source:
            record = next((source for source in inventory["datasets"] if source["id"] == options.source), None)
            if record is None:
                raise ValueError(f"Unknown dataset source {options.source!r}.")
            print(json.dumps(record, indent=2))
        else:
            target = inventory["baseline"]["target"]
            print(f"Verified {inventory['inventory_version']} with {len(inventory['datasets'])} dataset records.")
            print(f"Deployed baseline: {baseline['fit_rows']:,} fitted rows.")
            print(f"Expansion target: {target['min_training_rows']:,}–{target['max_training_rows']:,} eligible training rows.")
            for source in inventory["datasets"]:
                print(f"  {source['role']:14s} {source['id']}")
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        parser.exit(1, f"Dataset inventory check failed: {error}\n")


if __name__ == "__main__":
    main()
