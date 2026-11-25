import json
import unittest

import pandas as pd

from src.evaluation_metrics import build_evaluation_summary


class EvaluationMetricsTests(unittest.TestCase):
    def test_signals_score_only_labels_and_valid_decisions(self):
        index = pd.Index([5, 3, 1, 8, 9, 12, 0])
        labels = pd.Series([" benign ", "bot", "New class", "Unknown", "?", "BENIGN", "attack"], index=index)
        results = pd.DataFrame({
            "predicted_class": ["PortScan", " beNIGn ", "Bot", "Bot", "BENIGN", None, "N/A"],
            "is_model_generalized_attack": ["False", False, " TRUE ", True, pd.NA, 1.0, "unmappable"],
            "is_generalized_attack": True,
            "is_anomaly": [False, "1", "yes", True, True, "0.0", None],
            "is_source_burst_alert": True,
            "is_target_flood_activity": True,
        }, index=index)
        summary = build_evaluation_summary(labels, results, binary_threshold=0.75)
        self.assertEqual(summary["ground_truth"], {
            "total_rows": 7,
            "labeled_rows": 5,
            "unlabeled_rows": 2,
            "benign_rows": 2,
            "attack_rows": 3,
        })
        signals = summary["signals"]
        self.assertEqual(set(signals), {"random_forest", "binary_classifier", "isolation_forest"})
        self.assertEqual(signals["random_forest"]["confusion_matrix"], [[0, 1], [1, 1]])
        self.assertEqual(signals["binary_classifier"]["confusion_matrix"], [[1, 1], [1, 1]])
        self.assertEqual(signals["isolation_forest"]["confusion_matrix"], [[2, 0], [0, 1]])
        self.assertEqual(signals["binary_classifier"]["evaluated_rows"], 4)
        self.assertEqual(signals["binary_classifier"]["attack_precision"], 0.5)
        self.assertEqual(signals["binary_classifier"]["attack_recall"], 0.5)
        self.assertEqual(signals["binary_classifier"]["benign_false_positive_rate"], 0.5)
        self.assertEqual(signals["binary_classifier"]["threshold"], 0.75)
        self.assertEqual(signals["isolation_forest"]["evaluated_rows"], 3)
        json.dumps(summary, allow_nan=False)

    def test_benign_only_uses_fixed_matrix_and_null_recall(self):
        labels = pd.Series(["BENIGN"] * 3)
        signals = build_evaluation_summary(labels, pd.DataFrame({
            "predicted_class": ["BENIGN", "BENIGN", "Bot"],
            "is_anomaly": pd.Series([False, False, False], dtype="boolean"),
        }))["signals"]
        rf = signals["random_forest"]
        self.assertEqual(rf["confusion_matrix"], [[2, 1], [0, 0]])
        self.assertEqual(rf["attack_precision"], 0.0)
        self.assertIsNone(rf["attack_recall"])
        self.assertIsNone(rf["attack_recall_interval_95"])
        self.assertEqual(rf["benign_false_positive_rate"], 1 / 3)
        lower, upper = rf["benign_false_positive_rate_interval_95"]
        self.assertAlmostEqual(lower, 0.0614919447)
        self.assertAlmostEqual(upper, 0.7923403992)
        self.assertIsNone(signals["isolation_forest"]["attack_precision"])

    def test_attack_only_has_no_benign_false_positive_rate(self):
        labels = pd.Series(["Bot", "New Class"])
        results = pd.DataFrame({"is_anomaly": [True, True]})
        anomaly = build_evaluation_summary(labels, results)["signals"]["isolation_forest"]
        self.assertEqual(anomaly["confusion_matrix"], [[0, 0], [0, 2]])
        self.assertIsNone(anomaly["benign_false_positive_rate"])
        self.assertIsNone(anomaly["benign_false_positive_rate_interval_95"])
        self.assertEqual(anomaly["attack_recall"], 1.0)
        lower, upper = anomaly["attack_recall_interval_95"]
        self.assertAlmostEqual(lower, 0.3423802275)
        self.assertEqual(upper, 1.0)

    def test_binary_threshold_controls_availability_and_legacy_flag_is_readable(self):
        labels = pd.Series(["Bot", "BENIGN"])
        results = pd.DataFrame({"is_generalized_attack": [True, False]})
        absent = build_evaluation_summary(labels, results)["signals"]["binary_classifier"]
        self.assertFalse(absent["available"])
        self.assertEqual(absent["evaluated_rows"], 0)
        self.assertIsNone(absent["threshold"])
        active = build_evaluation_summary(
            labels, results, binary_threshold=0.0,
        )["signals"]["binary_classifier"]
        self.assertTrue(active["available"])
        self.assertEqual(active["confusion_matrix"], [[1, 0], [0, 1]])
        self.assertEqual(active["threshold"], 0.0)

    def test_missing_label_column_keeps_unlabeled_capture_count(self):
        results = pd.DataFrame({"predicted_class": ["BENIGN", "Bot"]})
        summary = build_evaluation_summary(None, results)
        self.assertEqual(summary["ground_truth"], {
            "total_rows": 2,
            "labeled_rows": 0,
            "unlabeled_rows": 2,
            "benign_rows": 0,
            "attack_rows": 0,
        })
        rf = summary["signals"]["random_forest"]
        self.assertTrue(rf["available"])
        self.assertEqual(rf["evaluated_rows"], 0)
        self.assertIsNone(rf["attack_recall"])

    def test_misaligned_indexes_are_rejected(self):
        labels = pd.Series(["BENIGN", "Bot"], index=[3, 2])
        results = pd.DataFrame({"is_anomaly": [False, True]}, index=[2, 3])
        with self.assertRaisesRegex(ValueError, "same row index"):
            build_evaluation_summary(labels, results)
