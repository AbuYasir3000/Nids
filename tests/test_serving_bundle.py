"""Verify candidate packaging and deserialization enforce the frozen receipts."""

from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from src.serving_bundle import ServingCatalog, _json_bytes


class ServingBundleTests(unittest.TestCase):
    def test_untrusted_artifact_is_rejected_before_deserialization(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            catalog = ServingCatalog(root)
            candidate_id = "boosted_trees"
            manifest = catalog._manifest(candidate_id)
            package = root / candidate_id
            package.mkdir()
            (package / "manifest.json").write_bytes(_json_bytes(manifest))
            (package / "feature-contract.json").write_bytes(
                (Path(__file__).resolve().parents[1] / "benchmarks" / "shared-flow-contract-v1.json").read_bytes(),
            )
            artifact = manifest["artifact"]
            (package / artifact["filename"]).write_bytes(b"x" * artifact["size_bytes"])
            # The guard applies independently of the interpreter's installed research versions.
            package_version = lambda name: manifest["runtime_packages"].get(name) or version(name)
            with patch("src.serving_bundle.version", package_version), patch("joblib.load") as deserialize:
                with self.assertRaisesRegex(ValueError, "artifact fingerprint mismatch"):
                    catalog.load(candidate_id)
                deserialize.assert_not_called()

    def test_package_manifest_cannot_override_cutoff(self):
        with TemporaryDirectory() as directory:
            catalog = ServingCatalog(directory)
            candidate_id = "boosted_trees"
            package = Path(directory) / candidate_id
            package.mkdir()
            manifest = {**catalog._manifest(candidate_id), "cutoff": 0.0}
            (package / "manifest.json").write_bytes(_json_bytes(manifest))
            with self.assertRaisesRegex(ValueError, "manifest differs"):
                catalog.load(candidate_id)
