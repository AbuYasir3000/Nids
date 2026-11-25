import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import joblib

from src import hybrid_detector
from src.model_provenance import describe_detector, load_model_artifact


class ModelProvenanceTests(unittest.TestCase):
    def test_hashes_the_loaded_bytes_and_preserves_feature_order(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "model.joblib"
            artifact = {"feature_columns": ["Feature α", "Feature B"]}
            joblib.dump(artifact, path, compress=3)
            original_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()

            loaded, fingerprint = load_model_artifact(path)
            joblib.dump({"feature_columns": list(reversed(artifact["feature_columns"]))}, path)
            _, changed = load_model_artifact(path)

        self.assertEqual(loaded, artifact)
        self.assertEqual(fingerprint["filename"], "model.joblib")
        self.assertEqual(fingerprint["feature_count"], 2)
        self.assertEqual(fingerprint["sha256"], original_sha256)
        self.assertNotEqual(changed["sha256"], fingerprint["sha256"])
        self.assertNotEqual(changed["feature_schema_sha256"], fingerprint["feature_schema_sha256"])

    def test_manifest_describes_loaded_models_even_if_file_later_disappears(self):
        with TemporaryDirectory() as directory:
            model_dir = Path(directory)
            rf_path = model_dir / "random_forest_v3.joblib"
            if_path = model_dir / "isolation_forest.joblib"
            artifacts = {"feature_columns": ["Flow Duration"], "medians": [3.0]}
            joblib.dump({**artifacts, "model": SimpleNamespace(n_features_in_=1)}, rf_path)
            joblib.dump({
                **artifacts,
                "model": SimpleNamespace(n_features_in_=1, offset_=-0.5),
                "scaler": SimpleNamespace(n_features_in_=1),
            }, if_path)
            with patch.multiple(
                hybrid_detector,
                RF_PATH=rf_path,
                IF_PATH=if_path,
                GENERALIZED_PATH=model_dir / "missing.joblib",
            ):
                detector = hybrid_detector.HybridNIDS()

        details = describe_detector(detector, source_format=".csv")
        self.assertEqual(details["source_format"], "csv")
        self.assertIsNone(details["extractor"])
        self.assertEqual(details["models"], detector.model_fingerprints)
        self.assertEqual(details["thresholds"]["isolation_forest_offset"], -0.5)
        self.assertNotIn("binary_classifier", details["models"])
        self.assertNotIn("binary_classifier", details["thresholds"])
        self.assertNotIn(directory, json.dumps(details, allow_nan=False))

    def test_legacy_metadata_has_no_invented_digest_or_absolute_path(self):
        detector = SimpleNamespace(
            model_artifacts={"random_forest": r"C:\models\random_forest.joblib"},
            feature_columns=["Flow Duration"],
            generalized_threshold=float("nan"),
        )
        details = describe_detector(detector, source_format="PCAPNG")
        self.assertEqual(details["models"]["random_forest"]["filename"], "random_forest.joblib")
        self.assertIsNone(details["models"]["random_forest"]["sha256"])
        self.assertEqual(details["models"]["random_forest"]["feature_count"], 1)
        self.assertNotIn("binary_classifier", details["thresholds"])
        self.assertEqual(details["extractor"]["name"], "CICFlowMeter")
        self.assertEqual(details["extractor"]["adapter_version"], 2)
        self.assertEqual(details["flow_contract_version"], 2)
        self.assertEqual(details["schema_version"], 1)
