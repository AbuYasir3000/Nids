import unittest
from dataclasses import replace

import numpy as np
import pandas as pd

from src.benchmark_captures import run_benchmark
from src.benchmark_dataset import BenchmarkDataset, BenchmarkSplit


def make_split(values, labels, captures):
    return BenchmarkSplit(
        features=pd.DataFrame({"Flow Duration": values}),
        labels=pd.Series(labels),
        capture_ids=pd.Series(captures),
    )


class CaptureBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.dataset = BenchmarkDataset(
            dataset_version="test-v1",
            dataset_sha256="a" * 64,
            split_version="test-split-v1",
            manifest_sha256="b" * 64,
            feature_columns=("Flow Duration",),
            train=make_split(
                [1, 3, 9, None, np.inf],
                ["BENIGN", "BENIGN", "Bot", "Bot", "Bot"],
                ["train.csv"] * 5,
            ),
            test=make_split(
                [8000, 9000, 15000],
                ["BENIGN", "Other attack", "Other attack"],
                ["benign.csv", "attack.csv", "attack.csv"],
            ),
        )

    def test_held_out_rows_cannot_change_imputation(self):
        first = run_benchmark(self.dataset)
        altered_test = replace(self.dataset.test, features=self.dataset.test.features * -100)
        second = run_benchmark(replace(self.dataset, test=altered_test))

        self.assertEqual(first["preprocessing"]["medians"], [3.0])
        self.assertEqual(first["preprocessing"], second["preprocessing"])

    def test_missing_training_feature_cannot_be_recovered_from_held_out_rows(self):
        empty_train = replace(self.dataset.train, features=self.dataset.train.features * np.nan)
        with self.assertRaisesRegex(ValueError, "No usable training values"):
            run_benchmark(replace(self.dataset, train=empty_train))

    def test_reports_per_capture_intervals_only_with_a_denominator(self):
        scores = run_benchmark(self.dataset)["held_out"]
        self.assertEqual(scores["overall"]["evaluated_rows"], 3)
        benign = scores["by_capture"]["benign.csv"]
        attack = scores["by_capture"]["attack.csv"]
        self.assertEqual(benign["evaluated_rows"], 1)
        self.assertIsNotNone(benign["benign_false_positive_rate_interval_95"])
        self.assertIsNone(benign["attack_recall_interval_95"])
        self.assertEqual(attack["evaluated_rows"], 2)
        self.assertIsNotNone(attack["attack_recall_interval_95"])
        self.assertIsNone(attack["benign_false_positive_rate_interval_95"])
