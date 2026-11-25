import gzip
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.benchmark_dataset import load_benchmark_dataset


_HEADER = "Flow ID,Source IP,Timestamp,Flow Duration,Total Fwd Packets,Label,SourceFile"
_ROWS = [
    "flow3,192.0.2.1,2025-09-02T00:00:00Z,bad,4,dDoS,two.csv",
    "flow1,192.0.2.2,2025-09-01T00:00:00Z,5,1,benign,one.csv",
    "flow2,192.0.2.1,2025-09-02T00:00:00Z,6,5,New family,two.csv",
]


class BenchmarkDatasetTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.manifest_path = self.root / "benchmark.json"
        self.dataset_path = self.root / "sample.csv.gz"
        self.manifest = {
            "schema_version": 1,
            "dataset_version": "test-dataset-v1",
            "split_version": "test-split-v1",
            "dataset_file": self.dataset_path.name,
            "feature_columns": ["Total Fwd Packets", "Flow Duration"],
            "splits": {"train": ["one.csv"], "test": ["two.csv"]},
        }
        self.write_dataset(_HEADER, _ROWS)

    def write_dataset(self, header, rows):
        payload = gzip.compress(("\n".join((header, *rows)) + "\n").encode())
        self.dataset_path.write_bytes(payload)
        self.manifest["dataset_sha256"] = hashlib.sha256(payload).hexdigest()

    def load(self):
        manifest_bytes = json.dumps(self.manifest).encode()
        self.manifest_path.write_bytes(manifest_bytes)
        return load_benchmark_dataset(self.manifest_path)

    def test_split_is_capture_disjoint_and_features_exclude_metadata(self):
        dataset = self.load()
        self.assertEqual(dataset.dataset_version, "test-dataset-v1")
        self.assertEqual(dataset.split_version, "test-split-v1")
        self.assertEqual(dataset.dataset_sha256, self.manifest["dataset_sha256"])
        self.assertEqual(
            dataset.manifest_sha256,
            hashlib.sha256(self.manifest_path.read_bytes()).hexdigest(),
        )
        self.assertEqual(dataset.train.capture_ids.tolist(), ["one.csv"])
        self.assertEqual(dataset.test.capture_ids.tolist(), ["two.csv", "two.csv"])
        self.assertEqual(tuple(dataset.train.features.columns), dataset.feature_columns)
        self.assertEqual(tuple(dataset.test.features.columns), dataset.feature_columns)
        self.assertEqual(dataset.feature_columns, ("Total Fwd Packets", "Flow Duration"))
        self.assertEqual(dataset.train.labels.tolist(), ["BENIGN"])
        self.assertEqual(dataset.test.labels.tolist(), ["DDoS", "New family"])
        self.assertEqual(dataset.test.features["Total Fwd Packets"].tolist(), [4, 5])
        self.assertEqual(dataset.test.features["Flow Duration"].iloc[0], "bad")
        for split in (dataset.train, dataset.test):
            self.assertTrue(split.features.index.equals(split.labels.index))
            self.assertTrue(split.features.index.equals(split.capture_ids.index))

    def test_rejects_content_changed_after_manifest_was_written(self):
        self.dataset_path.write_bytes(self.dataset_path.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.load()

    def test_rejects_overlapping_or_repeated_capture_assignments(self):
        with self.subTest(kind="overlap"):
            self.manifest["splits"]["test"] = ["two.csv", "one.csv"]
            with self.assertRaisesRegex(ValueError, "captures overlap"):
                self.load()
        with self.subTest(kind="repeated"):
            self.manifest["splits"]["test"] = ["two.csv", "two.csv"]
            with self.assertRaisesRegex(ValueError, "duplicate assignment"):
                self.load()

    def test_declared_captures_must_match_observed_captures_exactly(self):
        self.manifest["splits"]["test"] = ["unexpected.csv"]
        with self.assertRaisesRegex(ValueError, r"Missing captures .*unexpected.*Unassigned captures .*two"):
            self.load()

    def test_rejects_a_missing_capture_on_any_row(self):
        self.write_dataset(_HEADER, [*_ROWS, _ROWS[0].removesuffix("two.csv")])
        with self.assertRaisesRegex(ValueError, "row without a capture ID"):
            self.load()

    def test_rejects_identifier_or_label_features(self):
        for excluded in ("Flow ID", "source_ip", "Destination IP", "Timestamp", "Label", "SourceFile"):
            with self.subTest(excluded=excluded):
                self.manifest["feature_columns"] = ["Flow Duration", excluded]
                with self.assertRaisesRegex(ValueError, "include identifiers or label metadata"):
                    self.load()

    def test_rejects_missing_and_unexpected_schema_columns(self):
        self.write_dataset(_HEADER.replace("Flow Duration", "Extra Feature"), _ROWS)
        with self.assertRaisesRegex(ValueError, r"Missing .*Flow Duration.*Unexpected .*Extra Feature"):
            self.load()

    def test_rejects_duplicate_headers_before_pandas_renames_them(self):
        self.write_dataset(
            _HEADER + ",Flow Duration",
            [row + ",999" for row in _ROWS],
        )
        with self.assertRaisesRegex(ValueError, "duplicate CSV columns"):
            self.load()

    def test_unknown_label_markers_make_benchmark_invalid(self):
        for marker in ("Unknown", "?", "", "null"):
            with self.subTest(marker=marker):
                self.write_dataset(
                    _HEADER,
                    [row.replace(",dDoS,", f",{marker},") for row in _ROWS],
                )
                with self.assertRaisesRegex(ValueError, "1 rows with missing or unknown label markers"):
                    self.load()
