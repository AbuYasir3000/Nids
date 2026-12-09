"""Package and score frozen research candidates using their calibrated cutoffs."""

import argparse
from dataclasses import dataclass
import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

import pandas as pd

from .candidate_models import attack_scores
from .select_operating_points import _CONFIG_FIELDS, load_verified_candidate
from .serving_qualification import promotion_qualification
from .training_flow_contract import FEATURE_COLUMNS


_BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
# Update these pins through a reviewed evidence release. Operator requests and local
# bundle manifests cannot supply qualification evidence or change a cutoff.
_FROZEN_FILES = {
    "contract": ("shared-flow-contract-v1.json", "feff3c3a28930dec734e372d638da9486c1433b0bfb3d2008e6dee8f8ed5468d"),
    "candidate_receipt": ("model-candidates-v1.reference.json", "5a0a13196e21a797e449099bdad21ec05d35001e3d53385c5ccfe53792f34196"),
    "protocol": ("evaluation-protocol-v1.json", "20c44228ba690c3a9ea894de165d6534bc2faf97c6056c7aba400be1f5c1e0a5"),
    "selection": ("calibration-selection-v1.reference.json", "517d9242e2554fa95547cda6cfb9696aaae9a76d82e203197bd41817fdb42911"),
    "evaluation": ("phase19-evaluation-v1.reference.json", "26708fe9cc3543b0b3a58ec2c282f30b6205b7fb567c8497f37dad5ee669d5c2"),
}


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _frozen_records():
    records, fingerprints = {}, {}
    for key, (filename, expected) in _FROZEN_FILES.items():
        data = (_BENCHMARKS / filename).read_bytes()
        if _digest(data) != expected:
            raise ValueError(f"Serving evidence fingerprint mismatch for {filename}.")
        records[key] = json.loads(data)
        fingerprints[f"{key}_sha256"] = expected
    return records, fingerprints


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


@dataclass(frozen=True)
class ServingBundle:
    identity: dict
    candidate: object

    def score(self, features):
        if features.empty:
            return pd.Series(dtype="float64", index=features.index)
        values = features.loc[:, list(FEATURE_COLUMNS)].to_numpy(dtype="float64")
        return pd.Series(attack_scores(self.candidate, values), index=features.index)


class ServingCatalog:
    """Trust only reviewed research receipts and exact packaged artifact bytes."""

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else None
        self.records, self.fingerprints = _frozen_records()
        self.receipt = self.records["candidate_receipt"]
        self.protocol = self.records["protocol"]
        self.selection = self.records["selection"]
        self.evaluation = self.records["evaluation"]
        self.candidate_ids = tuple(self.protocol["calibration"]["candidate_ids"])
        self.configuration = {key: self.receipt[key] for key in _CONFIG_FIELDS}
        if (tuple(self.configuration["feature_columns"]) != FEATURE_COLUMNS
                or self.configuration["contract_sha256"] != self.fingerprints["contract_sha256"]
                or self.protocol["candidate_receipt_sha256"] != self.fingerprints["candidate_receipt_sha256"]
                or self.selection["protocol_sha256"] != self.fingerprints["protocol_sha256"]
                or self.selection["candidate_receipt_sha256"] != self.fingerprints["candidate_receipt_sha256"]):
            raise ValueError("Serving evidence records disagree about the training contract or calibration.")
        for filename, expected in self.configuration["implementation_sha256"].items():
            if _digest(Path(__file__).with_name(filename).read_bytes()) != expected:
                raise ValueError(f"Serving implementation fingerprint mismatch for {filename}.")

    def _manifest(self, candidate_id):
        if candidate_id not in self.candidate_ids and candidate_id != self.protocol["calibration"]["baseline_id"]:
            raise ValueError("Choose a frozen research candidate.")
        entry = self.receipt["candidates"][candidate_id]
        artifact = entry["artifact"]
        selection = self.selection["results"][candidate_id]
        cutoff = selection["cutoff"]
        if (selection["artifact_sha256"] != artifact["sha256"] or selection["score_kind"] != entry["score_kind"]
                or cutoff["comparison"] != ">" or not math.isfinite(cutoff["threshold"])):
            raise ValueError("Candidate artifact and frozen cutoff metadata disagree.")
        return {
            "schema_version": 1,
            "candidate_id": candidate_id,
            "artifact": {key: artifact[key] for key in ("filename", "sha256", "size_bytes")},
            "score_kind": entry["score_kind"],
            "comparison": cutoff["comparison"],
            "cutoff": cutoff["threshold"],
            "feature_contract_version": self.records["contract"]["version"],
            "feature_columns": list(FEATURE_COLUMNS),
            "preprocessing": entry["preprocessing"],
            "provenance": {
                **self.fingerprints,
                "corpus_manifest_sha256": self.configuration["corpus_manifest_sha256"],
                "training_csv_sha256": self.configuration["training_csv_sha256"],
                "implementation_sha256": self.configuration["implementation_sha256"],
            },
            "runtime_packages": self.receipt["runtime"]["packages"],
        }

    def identity(self, candidate_id):
        manifest = self._manifest(candidate_id)
        return {
            **{key: manifest[key] for key in ("candidate_id", "score_kind", "comparison", "cutoff", "feature_contract_version", "provenance")},
            "sha256": manifest["artifact"]["sha256"],
            "bundle_manifest_sha256": _digest(_json_bytes(manifest)),
        }

    def qualification(self, candidate_id=None):
        identity = self.identity(candidate_id) if candidate_id is not None else None
        return promotion_qualification(
            candidate_id, artifact_sha256=identity["sha256"] if identity else None,
            cutoff=identity["cutoff"] if identity else None, protocol=self.protocol,
            selection=self.selection, evaluation=self.evaluation, fingerprints=self.fingerprints,
        )

    def installed(self):
        return [candidate_id for candidate_id in self.candidate_ids
                if self.directory is not None and (self.directory / candidate_id / "manifest.json").is_file()]

    def _load(self, directory, manifest):
        data = _json_bytes(manifest)
        with (directory / "manifest.json").open("rb") as source:
            if source.read(len(data) + 1) != data:
                raise ValueError("Serving bundle manifest differs from the frozen evidence.")
        contract = (_BENCHMARKS / _FROZEN_FILES["contract"][0]).read_bytes()
        if _digest(contract) != self.fingerprints["contract_sha256"]:
            raise ValueError("Local serving contract differs from its frozen fingerprint.")
        with (directory / "feature-contract.json").open("rb") as source:
            if source.read(len(contract) + 1) != contract:
                raise ValueError("Serving bundle feature contract differs from the frozen contract.")
        return self._load_artifact(directory, manifest)

    def _load_artifact(self, directory, manifest):
        for package, expected in manifest["runtime_packages"].items():
            if version(package) != expected:
                raise ValueError(f"Serving requires the frozen version of {package} ({expected}).")
        candidate_id = manifest["candidate_id"]
        candidate = load_verified_candidate(directory, candidate_id, self.receipt["candidates"][candidate_id], self.configuration)
        return ServingBundle(self.identity(candidate_id), candidate)

    def load(self, candidate_id):
        if candidate_id not in self.candidate_ids:
            raise ValueError("Choose a frozen research serving candidate.")
        manifest = self._manifest(candidate_id)
        if self.directory is None:
            raise ValueError("The research serving bundle directory is unavailable.")
        return self._load(self.directory / candidate_id, manifest)

    def load_for_comparison(self, candidate_id, research_directory):
        """Load a receipt-pinned research artifact or its installed serving package."""
        manifest = self._manifest(candidate_id)
        if research_directory is not None:
            directory = Path(research_directory)
            try:
                return self._load_artifact(directory, manifest)
            except FileNotFoundError:
                pass
        if candidate_id in self.installed():
            return self.load(candidate_id)
        raise FileNotFoundError(manifest["artifact"]["filename"])

    def package(self, candidate_id, research_directory):
        if candidate_id not in self.candidate_ids:
            raise ValueError("Choose a frozen research serving candidate.")
        manifest = self._manifest(candidate_id)
        self.directory.mkdir(parents=True, exist_ok=True)
        destination = self.directory / candidate_id
        if destination.exists():
            self._load(destination, manifest)
            return destination
        filename = manifest["artifact"]["filename"]
        limit = manifest["artifact"]["size_bytes"]
        with (Path(research_directory) / filename).open("rb") as source:
            data = source.read(limit + 1)
        if len(data) != limit or _digest(data) != manifest["artifact"]["sha256"]:
            raise ValueError(f"Candidate artifact fingerprint mismatch for {candidate_id}.")
        with TemporaryDirectory(prefix=".argus-bundle-", dir=self.directory) as staging:
            staged = Path(staging) / candidate_id
            staged.mkdir()
            (staged / filename).write_bytes(data)
            (staged / "manifest.json").write_bytes(_json_bytes(manifest))
            shutil.copyfile(_BENCHMARKS / _FROZEN_FILES["contract"][0], staged / "feature-contract.json")
            self._load(staged, manifest)
            staged.rename(destination)
        return destination


def score_capture(bundle, features, reasons):
    """Return aligned, nullable decisions and scores for one capture model."""
    scores = bundle.score(features)
    decisions = scores.gt(bundle.identity["cutoff"]).astype("boolean").reindex(reasons.index)
    excluded = reasons[reasons.ne("")]
    return scores.reindex(reasons.index), decisions, {
        "eligible_rows": len(features),
        "unscored_rows": len(excluded),
        "alert_rows": int(decisions.sum()),
        "unscored_reasons": {name: int(count) for name, count in excluded.value_counts().items()},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--candidates-dir", type=Path, default=Path("data/processed/netraids-candidates-v1"))
    parser.add_argument("--output-dir", type=Path, default=Path("data/processed/netraids-serving-v1"))
    args = parser.parse_args(argv)
    try:
        catalog = ServingCatalog(args.output_dir)
        destination = catalog.package(args.candidate, args.candidates_dir)
        print(destination)
        print(catalog.qualification(args.candidate)["reason"])
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
