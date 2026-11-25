import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from src.benchmark_dataset import BenchmarkDataset, BenchmarkSplit
from src.capture_model_comparison import MODEL_LABELS, CaptureModelComparison
from src.compare_benchmark_models import _evaluate_scores, run_comparison


def _held_out_split():
    return BenchmarkSplit(
        features=pd.DataFrame({"Flow Duration": [1.0, 1.5, 8.0, 9.0]}),
        labels=pd.Series(["BENIGN", "DDoS", "BENIGN", "PortScan"], dtype="string"),
        capture_ids=pd.Series(["ddos.csv", "ddos.csv", "scan.csv", "scan.csv"]),
    )


class ModelComparisonTests(unittest.TestCase):
    def test_accuracy_uses_all_flows_and_the_raw_half_score_cutoff(self):
        scores = _evaluate_scores([-0.2, 0.5, 1.2, 0.1], _held_out_split())
        summary = scores["overall"]

        self.assertEqual(summary["confusion_matrix"], [[1, 1], [1, 1]])
        self.assertEqual(summary["accuracy"], 0.5)
        self.assertEqual(summary["balanced_accuracy"], 0.5)
        low, high = summary["accuracy_interval_95"]
        self.assertLess(low, summary["accuracy"])
        self.assertGreater(high, summary["accuracy"])
        self.assertEqual(scores["by_capture"]["ddos.csv"]["accuracy"], 1)
        self.assertEqual(scores["by_capture"]["scan.csv"]["accuracy"], 0)

    def test_missing_or_nonfinite_model_scores_fail_the_comparison(self):
        for scores in ([0, 1], [0, 0.5, np.nan, 1]):
            with self.subTest(scores=scores), self.assertRaisesRegex(ValueError, "every held-out flow"):
                _evaluate_scores(scores, _held_out_split())

    def test_upload_comparison_excludes_placeholder_labels(self):
        frame = _held_out_split().features
        labels = pd.Series([" benign ", "Unknown", "?", "Unknown attack"], index=frame.index)
        models = CaptureModelComparison(tuple(frame.columns), dict.fromkeys(MODEL_LABELS), "a" * 64)

        with patch(
            "src.capture_model_comparison.attack_scores",
            return_value=np.array([0.1, 0.9, 0.9, 0.9]),
        ):
            report = models.compare(frame, labels)

        self.assertEqual(report["total_flows"], 4)
        self.assertEqual(report["labeled_flows"], 2)
        for model in report["models"].values():
            self.assertEqual(model["predicted_attack"], 3)
            self.assertEqual(model["evaluation"]["evaluated_rows"], 2)
            self.assertEqual(model["evaluation"]["confusion_matrix"], [[1, 0], [0, 1]])

    def test_every_model_evaluates_the_same_capture_rows(self):
        train = BenchmarkSplit(
            features=pd.DataFrame({"Flow Duration": [0.0, 1.0, None, 7.0, 8.0, 9.0] * 8}),
            labels=pd.Series((["BENIGN"] * 3 + ["Bot"] * 3) * 8, dtype="string"),
            capture_ids=pd.Series(["train.csv"] * 48),
        )
        dataset = BenchmarkDataset(
            dataset_version="test-v1",
            dataset_sha256="a" * 64,
            split_version="test-split-v1",
            manifest_sha256="b" * 64,
            feature_columns=("Flow Duration",),
            train=train,
            test=_held_out_split(),
        )
        report = run_comparison(dataset)
        self.assertEqual(set(report["models"]), {"random_forest", "linear_regression", "deep_learning"})
        self.assertEqual(report["preprocessing"]["fit_split"], "train")
        for name, model in report["models"].items():
            with self.subTest(model=name):
                self.assertEqual(model["overall"]["evaluated_rows"], 4)
                matrices = [capture["confusion_matrix"] for capture in model["by_capture"].values()]
                np.testing.assert_array_equal(np.sum(matrices, axis=0), model["overall"]["confusion_matrix"])
