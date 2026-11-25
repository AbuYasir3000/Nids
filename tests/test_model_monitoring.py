import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import pandas as pd

from src.model_monitoring import (
    DRIFT_FEATURES,
    build_drift_reference,
    compare_shadow_model,
    load_drift_reference,
    measure_capture_drift,
)


def _reference():
    training = pd.DataFrame({name: [0, 10, 20, 30] for name in DRIFT_FEATURES})
    return build_drift_reference(SimpleNamespace(
        dataset_version="test-data-v1",
        split_version="test-split-v1",
        manifest_sha256="a" * 64,
        train=SimpleNamespace(features=training),
        test=SimpleNamespace(features=training * 100),
    ))


class CaptureDriftTests(unittest.TestCase):
    def test_training_bins_are_fixed_and_matching_observations_have_zero_distance(self):
        baseline = _reference()
        self.assertEqual(baseline["reference"]["training_rows"], 4)
        self.assertEqual(baseline["features"][0]["boundaries"][0], 7.5)
        capture = pd.DataFrame({name: [0, 10, 20, 30] for name in DRIFT_FEATURES})
        report = measure_capture_drift(capture, baseline)
        self.assertEqual(report["total_flows"], 4)
        for feature in report["features"]:
            with self.subTest(feature=feature["name"]):
                self.assertEqual(feature["distance"], 0.0)
                self.assertEqual((feature["observed_rows"], feature["missing_rows"]), (4, 0))
                self.assertEqual(sum(bucket["capture_count"] for bucket in feature["buckets"]), 4)

    def test_reports_shift_missing_values_and_half_open_boundaries(self):
        capture = pd.DataFrame({
            "Flow Duration": [7.5, 7.5, 7.5, float("inf")],
            "Flow Packets/s": [None, -3, "not observed", 0],
            "Total Fwd Packets": [True, -2, 2.25, "7"],
        })
        report = measure_capture_drift(capture, _reference())
        duration, rate, forward, backward = report["features"]
        self.assertEqual(duration["distance"], 0.75)
        self.assertEqual(duration["buckets"][0]["capture_count"], 0)
        self.assertEqual(duration["buckets"][1]["capture_count"], 3)
        self.assertEqual(rate["observed_rows"], 1)
        self.assertEqual(forward["observed_rows"], 1)
        self.assertEqual((backward["missing_rows"], backward["distance"]), (4, None))

    def test_loads_the_bundled_reference_and_rejects_invalid_bucket_counts(self):
        bundled = load_drift_reference()
        self.assertEqual(bundled["reference"]["training_rows"], 93_323)
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "reference.json"
            baseline = _reference()
            baseline["features"][0]["counts"][0] += 5
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "buckets"):
                load_drift_reference(path)


class ShadowComparisonTests(unittest.TestCase):
    def test_alert_and_class_disagreements_have_distinct_counts(self):
        index = [51, 52, 54, 55, 56, 57]
        active = pd.Series([" benign ", "PortScan", "DDoS", None, "Bot", "BENIGN"], index=index)
        shadow = pd.Series(["BENIGN", "DDoS", "BENIGN", "DDoS", "Bot", None], index=index)
        actual = pd.Series(["BENIGN", "DDoS", "DDoS", "DDoS", None, "BENIGN"], index=index)
        report = compare_shadow_model(active, shadow, actual)

        self.assertEqual(report["compared_rows"], 4)
        self.assertEqual(report["class_disagreement_rows"], 2)
        self.assertEqual(report["alert_disagreement_rows"], 1)
        self.assertEqual(report["alert_disagreement_rate"], 0.25)
        self.assertEqual(report["active_only_alerts"], 1)
        self.assertEqual(report["shadow_only_alerts"], 0)
        low, high = report["alert_disagreement_interval_95"]
        self.assertLess(low, 0.25)
        self.assertGreater(high, 0.25)
        self.assertEqual(report["active_evaluation"]["evaluated_rows"], 3)
        self.assertEqual(report["active_evaluation"]["class_accuracy"], 2 / 3)
        self.assertEqual(report["active_evaluation"]["attack_recall"], 1.0)
        self.assertEqual(report["shadow_evaluation"]["attack_recall"], 0.5)
        self.assertEqual(report["shadow_evaluation"]["benign_false_positive_rate"], 0.0)

    def test_unlabeled_and_unpaired_rows_leave_metrics_unavailable(self):
        unlabeled = compare_shadow_model(["BENIGN", "DDoS"], ["PortScan", "DDoS"])
        self.assertIsNone(unlabeled["active_evaluation"])
        self.assertIsNone(unlabeled["shadow_evaluation"])
        self.assertEqual(unlabeled["shadow_only_alerts"], 1)
        no_overlap = compare_shadow_model([None], ["DDoS"], ["DDoS"])
        self.assertEqual(no_overlap["compared_rows"], 0)
        self.assertIsNone(no_overlap["class_disagreement_rate"])
        self.assertIsNone(no_overlap["alert_disagreement_interval_95"])
        self.assertIsNone(no_overlap["shadow_evaluation"])

    def test_refuses_misaligned_predictions_and_labels(self):
        active = pd.Series(["BENIGN"], index=[2])
        with self.assertRaisesRegex(ValueError, "row index"):
            compare_shadow_model(active, pd.Series(["BENIGN"], index=[1]))
        with self.assertRaisesRegex(ValueError, "row index"):
            compare_shadow_model(active, active, pd.Series(["BENIGN"], index=[1]))
