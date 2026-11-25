import json
import unittest

import pandas as pd

from src.detection_policy_metrics import evaluate_detection_policy
from src.traffic_features import behavioral_flow_metadata


_SIGNALS = (
    "random_forest", "binary_classifier", "isolation_forest", "source_burst",
    "high_rate_multiport", "target_flood",
)


def _policy(*disabled):
    return {"signals": {name: {"enabled": name not in disabled} for name in _SIGNALS}}


class DetectionPolicyMetricsTests(unittest.TestCase):
    def setUp(self):
        self.labels = pd.Series([" benign ", "Bot", "DDoS", None, "BENIGN", "N/A"])
        self.results = pd.DataFrame({
            "predicted_class": ["Bot", "BENIGN", "Bot", "BENIGN", None, "Bot"],
            "is_model_generalized_attack": ["TRUE", "invalid", False, True, "false", pd.NA],
            "is_generalized_attack": True,
            "is_anomaly": [False, True, None, True, False, "1"],
            "is_source_burst_alert": [True, True, True, "weird", False, False],
            "is_high_rate_multiport_activity": [False, True, True, True, False, True],
            "is_target_flood_activity": [False, True, True, True, True, "bogus"],
        })
        self.metadata = behavioral_flow_metadata(pd.DataFrame({
            "Source IP": ["192.0.2.1", "192.0.2.2", None, "192.0.2.3", "192.0.2.3", "192.0.2.4"],
            "Destination IP": ["192.0.2.8", "192.0.2.8", "192.0.2.8", None, "192.0.2.8", "192.0.2.9"],
            "Destination Port": [443, None, 53, 443, 443, 65536],
            "Timestamp": ["2024-01-01T00:00:00Z"] * 4 + ["bad", "2024-01-01T00:00:10Z"],
            "Total Fwd Packets": [10, 1, None, 1, 2, 4],
            "Total Backward Packets": [0, 1, 0, 0, 0, 0],
        }))

    def test_signal_rates_exclude_invalid_flags_and_missing_required_metadata(self):
        evaluation = evaluate_detection_policy(self.labels, self.results, self.metadata, _policy())
        self.assertEqual(evaluation["total_flows"], 6)
        self.assertEqual(evaluation["labeled_flows"], 4)
        expected = {
            "random_forest": (5, 3, [[0, 1], [1, 1]], 0.5, 1.0),
            "binary_classifier": (4, 3, [[1, 1], [1, 0]], 0.0, 0.5),
            "isolation_forest": (5, 3, [[2, 0], [0, 1]], 1.0, 0.0),
            "source_burst": (3, 2, [[0, 1], [0, 1]], 1.0, 1.0),
            "high_rate_multiport": (2, 1, [[1, 0], [0, 0]], None, 0.0),
            "target_flood": (2, 2, [[1, 0], [0, 1]], 1.0, 0.0),
        }
        for label, (eligible, evaluated, matrix, recall, false_alert_rate) in expected.items():
            with self.subTest(signal=label):
                signal = evaluation["signals"][label]
                self.assertTrue(signal["available"])
                self.assertEqual(signal["eligible_rows"], eligible)
                self.assertEqual(signal["evaluated_rows"], evaluated)
                self.assertEqual(signal["confusion_matrix"], matrix)
                self.assertEqual(signal["attack_recall"], recall)
                self.assertEqual(signal["benign_false_positive_rate"], false_alert_rate)
                self.assertEqual(signal["eligible_attack_rows"], sum(matrix[1]))
                self.assertEqual(signal["eligible_benign_rows"], sum(matrix[0]))
                self.assertEqual(signal["attack_recall_interval_95"] is None, recall is None)
                self.assertIsNotNone(signal["benign_false_positive_rate_interval_95"])
        json.dumps(evaluation, allow_nan=False)

    def test_disagreement_uses_pairwise_overlap_even_without_capture_labels(self):
        evaluation = evaluate_detection_policy(None, self.results, self.metadata, _policy())
        self.assertEqual(evaluation["labeled_flows"], 0)
        for signal in evaluation["signals"].values():
            self.assertEqual(signal["evaluated_rows"], 0)
            self.assertIsNone(signal["attack_recall"])
            self.assertIsNone(signal["benign_false_positive_rate"])

        rf_binary, rf_anomaly, binary_anomaly = evaluation["disagreements"]
        self.assertEqual((rf_binary["left"], rf_binary["right"]), ("random_forest", "binary_classifier"))
        self.assertEqual(rf_binary["compared_rows"], 3)
        self.assertEqual(rf_binary["unpaired_rows"], 3)
        self.assertEqual(rf_binary["disagreement_rows"], 2)
        self.assertEqual(rf_binary["rate"], 2 / 3)
        self.assertEqual(rf_binary["both_flagged"], 1)
        self.assertEqual(rf_binary["left_only"], 1)
        self.assertEqual(rf_binary["right_only"], 1)
        self.assertEqual(rf_binary["neither_flagged"], 0)
        low, high = rf_binary["interval_95"]
        self.assertLess(low, 2 / 3)
        self.assertGreater(high, 2 / 3)
        self.assertEqual(rf_anomaly["rate"], 3 / 4)
        self.assertEqual(binary_anomaly["rate"], 1 / 3)

    def test_disabled_or_missing_decisions_do_not_add_negatives(self):
        evaluation = evaluate_detection_policy(
            self.labels, self.results.drop(columns="is_anomaly"), self.metadata,
            _policy("binary_classifier", "source_burst"),
        )
        self.assertTrue(evaluation["signals"]["random_forest"]["available"])
        for label in ("binary_classifier", "isolation_forest", "source_burst"):
            signal = evaluation["signals"][label]
            self.assertFalse(signal["available"])
            self.assertEqual(signal["eligible_rows"], 0)
            self.assertEqual(signal["confusion_matrix"], [[0, 0], [0, 0]])
            self.assertIsNone(signal["benign_false_positive_rate"])
        for pair in evaluation["disagreements"]:
            self.assertEqual(pair["compared_rows"], 0)
            self.assertEqual(pair["unpaired_rows"], 6)
            self.assertIsNone(pair["rate"])
            self.assertIsNone(pair["interval_95"])

    def test_input_indexes_must_align(self):
        with self.assertRaisesRegex(ValueError, "Flow metadata and predictions"):
            evaluate_detection_policy(self.labels, self.results, self.metadata.iloc[::-1], _policy())
        with self.assertRaisesRegex(ValueError, "Ground-truth labels and predictions"):
            evaluate_detection_policy(self.labels.iloc[::-1], self.results, self.metadata, _policy())
