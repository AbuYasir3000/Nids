import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import pandas as pd

from src.hybrid_detector import HybridNIDS
from src.model_lifecycle import LifecycleError, ModelLifecycle, pinned_active_model_path


BASELINE = "random_forest.joblib"
V2 = "random_forest_v2.joblib"
V3 = "random_forest_v3.joblib"


class ModelLifecycleTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.model_dir = Path(directory.name)
        self.state_path = self.model_dir / "lifecycle.json"
        for name in (BASELINE, V2, V3):
            (self.model_dir / name).write_bytes(name.encode())
        self.columns = ("feature_a", "feature_b")
        self.calls = []
        self.default = self.load(self.model_dir / V3)

    def load(self, path):
        self.calls.append(path.name)
        contents = path.read_bytes()
        return SimpleNamespace(
            feature_columns=self.columns,
            model_fingerprints={"random_forest": {
                "filename": path.name,
                "sha256": hashlib.sha256(contents).hexdigest(),
                "feature_schema_sha256": "a" * 64,
            }},
        )

    def lifecycle(self, loader=None):
        return ModelLifecycle(
            self.state_path, model_dir=self.model_dir, default_detector=self.default,
            loader=loader if loader is not None else self.load,
        )

    def test_restart_and_rollback_preserve_the_audit_chain(self):
        lifecycle = self.lifecycle()
        self.assertFalse(self.state_path.exists())
        self.assertIsNone(pinned_active_model_path(self.state_path, self.model_dir))
        initial = lifecycle.snapshot()
        self.assertIs(initial.active_detector, self.default)
        self.assertIsNone(initial.shadow_detector)
        self.assertEqual(initial.revision, 0)
        self.assertEqual([item["filename"] for item in lifecycle.describe()["candidates"]], [BASELINE, V2, V3])

        selected = lifecycle.select_shadow(V2, "Review candidate predictions", 0)
        self.assertIs(lifecycle.snapshot().active_detector, initial.active_detector)
        self.assertEqual(selected["shadow"]["filename"], V2)
        self.assertEqual(self.lifecycle().describe(), selected)

        promoted = lifecycle.promote("Candidate reviewed on captured flows", 1)
        self.assertIs(initial.active_detector, self.default)
        self.assertEqual(promoted["active"]["filename"], V2)
        self.assertEqual(promoted["previous_active"]["filename"], V3)
        self.assertIsNone(promoted["shadow"])
        self.assertEqual(pinned_active_model_path(self.state_path, self.model_dir), self.model_dir / V2)

        restarted = self.lifecycle()
        restored = restarted.rollback("Restore the prior operating point", 2)
        self.assertEqual(restored["active"]["filename"], V3)
        self.assertEqual(restored["previous_active"]["filename"], V2)
        self.assertEqual(restored["revision"], 3)
        self.assertEqual([item["action"] for item in restored["history"]], ["select_shadow", "promote", "rollback"])
        self.assertEqual(restored["history"][1]["after"], restored["history"][2]["before"])
        self.assertTrue(restored["history"][2]["changed_at"].endswith("+00:00"))
        self.assertEqual(self.lifecycle().describe(), restored)

    def test_staged_write_failure_preserves_live_models_and_persisted_revision(self):
        lifecycle = self.lifecycle()
        lifecycle.select_shadow(V2, "Evaluate candidate", 0)
        snapshot = lifecycle.snapshot()
        contents = self.state_path.read_bytes()
        with patch("src.model_lifecycle.os.fsync", side_effect=OSError("storage unavailable")):
            with self.assertRaises(LifecycleError) as error:
                lifecycle.promote("Promote candidate", 1)
        self.assertEqual(error.exception.status_code, 503)
        self.assertIs(lifecycle.snapshot(), snapshot)
        self.assertEqual(self.state_path.read_bytes(), contents)
        self.assertEqual(list(self.model_dir.glob(".netra-lifecycle-*.tmp")), [])

    def test_replaced_shadow_does_not_promote_or_load_on_restart(self):
        lifecycle = self.lifecycle()
        lifecycle.select_shadow(V2, "Evaluate candidate", 0)
        contents = self.state_path.read_bytes()
        calls = self.calls.copy()
        (self.model_dir / V2).write_bytes(b"different candidate bytes")
        with self.assertRaisesRegex(LifecycleError, "hash differs"):
            lifecycle.promote("Promote candidate", 1)
        restored = self.lifecycle()
        self.assertIsNone(restored.snapshot().shadow_detector)
        self.assertEqual(restored.describe()["active"]["filename"], V3)
        self.assertIn("hash differs", restored.describe()["shadow_error"])
        with self.assertRaisesRegex(LifecycleError, "hash differs"):
            restored.promote("Promote unavailable candidate", 1)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.state_path.read_bytes(), contents)
        self.assertEqual(lifecycle.snapshot().revision, 1)

    def test_replaced_previous_artifact_cannot_be_restored(self):
        lifecycle = self.lifecycle()
        lifecycle.select_shadow(V2, "Evaluate candidate", 0)
        lifecycle.promote("Promote candidate", 1)
        (self.model_dir / V3).write_bytes(b"replacement for previous model")
        with self.assertRaisesRegex(LifecycleError, "hash differs"):
            lifecycle.rollback("Restore previous", 2)
        self.assertEqual(lifecycle.describe()["active"]["filename"], V2)
        self.assertEqual(lifecycle.snapshot().revision, 2)

    def test_replaced_active_model_fails_preload_pin_check(self):
        lifecycle = self.lifecycle()
        lifecycle.select_shadow(V2, "Evaluate candidate", 0)
        lifecycle.promote("Promote candidate", 1)
        (self.model_dir / V2).write_bytes(b"replacement for active model")
        with self.assertRaisesRegex(LifecycleError, "hash differs"):
            pinned_active_model_path(self.state_path, self.model_dir)

    def test_rejects_paths_and_incompatible_feature_order(self):
        lifecycle = self.lifecycle()
        with self.assertRaises(LifecycleError) as unavailable:
            lifecycle.select_shadow("../random_forest_v2.joblib", "Select invalid path", 0)
        self.assertEqual(unavailable.exception.status_code, 404)

        def incompatible(path):
            detector = self.load(path)
            detector.feature_columns = tuple(reversed(self.columns))
            return detector

        with self.assertRaisesRegex(LifecycleError, "feature order differs"):
            self.lifecycle(incompatible).select_shadow(V2, "Check shape mismatch", 0)
        self.assertFalse(self.state_path.exists())
        self.assertEqual(lifecycle.snapshot().revision, 0)

    def test_concurrent_changes_with_the_same_revision_apply_once(self):
        lifecycle = self.lifecycle()

        def select(name):
            try:
                return lifecycle.select_shadow(name, f"Review {name}", 0)
            except LifecycleError as error:
                return error

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(select, [V2, BASELINE]))
        self.assertEqual(sum(isinstance(value, dict) for value in outcomes), 1)
        conflict = next(value for value in outcomes if isinstance(value, LifecycleError))
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(lifecycle.snapshot().revision, 1)
        self.assertEqual(json.loads(self.state_path.read_text())["revision"], 1)

    def test_shadow_predictions_use_saved_preprocessing_and_keep_the_row_index(self):
        detector = HybridNIDS(load_models=False)
        detector.rf_model = Mock()
        detector.rf_model.predict.return_value = [" benign ", "PortScan"]
        detector.feature_columns = ["feature_a"]
        detector.medians = pd.Series({"feature_a": 7.0})
        capture = pd.DataFrame({"feature_a": [float("nan"), 3.0]}, index=[8, 4])
        labels = detector.predict_random_forest(capture)
        self.assertEqual(labels.tolist(), ["BENIGN", "PortScan"])
        self.assertEqual(labels.index.tolist(), [8, 4])
        self.assertEqual(detector.rf_model.predict.call_args.args[0]["feature_a"].tolist(), [7.0, 3.0])
