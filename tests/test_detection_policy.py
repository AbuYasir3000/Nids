import hashlib
import json
from types import SimpleNamespace
import unittest

from src.detection_policy import describe_detection_policy, read_threshold_calibration
from src.model_provenance import describe_detector


def loaded_detector():
    fingerprints = {
        name: {
            "filename": name + ".joblib", "sha256": digest * 64,
            "feature_count": 2, "feature_schema_sha256": "d" * 64,
        }
        for name, digest in zip(("random_forest", "binary_classifier", "isolation_forest"), "abc")
    }
    return SimpleNamespace(
        rf_model=object(),
        if_model=SimpleNamespace(offset_=-0.4),
        generalized_model_ready=True,
        generalized_threshold=0.83,
        source_burst_threshold=78,
        model_fingerprints=fingerprints,
        threshold_calibration=read_threshold_calibration({
            "calibration_capture": r"C:\private\development.csv",
            "calibration_target_fpr": 0.001,
            "calibration_observed_fpr": 0.0008,
            "calibration_attack_recall": float("nan"),
            "source_burst_calibration_fpr": 0.0,
            "source_burst_attack_recall": 0.77,
        }),
    )


def policy_for(detector, source_format="csv"):
    return describe_detection_policy(detector, describe_detector(detector, source_format=source_format))


class DetectionPolicyTests(unittest.TestCase):
    def test_snapshot_matches_active_cutoffs_and_condition_boundaries(self):
        detector = loaded_detector()
        policy = policy_for(detector)
        self.assertEqual(policy["version"], "argus-detection-policy-v1")
        expected_conditions = {
            "random_forest": [("!=", "BENIGN")],
            "binary_classifier": [(">", 0.83)],
            "isolation_forest": [("<", 0)],
            "source_burst": [(">", 78)],
            "high_rate_multiport": [(">", 78), (">", 54)],
            "target_flood": [(">", 1000), (">=", 0.9), (">=", 1), ("<=", 2), ("==", 0)],
        }
        self.assertEqual(set(policy["signals"]), set(expected_conditions))
        for name, pairs in expected_conditions.items():
            with self.subTest(signal=name):
                signal = policy["signals"][name]
                self.assertTrue(signal["enabled"])
                self.assertEqual([(test["operator"], test["value"]) for test in signal["conditions"]], pairs)
        self.assertEqual(policy["signals"]["isolation_forest"]["parameters"]["estimator_offset"], -0.4)
        self.assertEqual(policy["signals"]["binary_classifier"]["artifact"], detector.model_fingerprints["binary_classifier"])

    def test_hash_is_canonical_cross_capture_and_changes_for_cutoff_or_artifact(self):
        detector = loaded_detector()
        policy = policy_for(detector)
        content = {key: value for key, value in policy.items() if key != "sha256"}
        canonical = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        self.assertEqual(policy["sha256"], hashlib.sha256(canonical.encode("utf-8")).hexdigest())
        self.assertEqual(policy, policy_for(detector, source_format="pcapng"))

        detector.generalized_threshold = 0.84
        self.assertNotEqual(policy_for(detector)["sha256"], policy["sha256"])
        detector.generalized_threshold = 0.83
        detector.model_fingerprints["random_forest"]["sha256"] = "e" * 64
        self.assertNotEqual(policy_for(detector)["sha256"], policy["sha256"])

    def test_calibration_includes_available_development_scalars_and_capture_basename(self):
        signals = policy_for(loaded_detector())["signals"]
        self.assertEqual(signals["binary_classifier"]["calibration"], {
            "scope": "development_capture", "capture": "development.csv",
            "target_false_positive_rate": 0.001, "observed_false_positive_rate": 0.0008,
        })
        self.assertEqual(signals["source_burst"]["calibration"], {
            "scope": "development_capture", "capture": "development.csv",
            "target_false_positive_rate": 0.001, "observed_false_positive_rate": 0.0,
            "observed_attack_recall": 0.77,
        })
        self.assertNotIn("calibration", signals["target_flood"])

    def test_unconfigured_signals_have_no_active_threshold_conditions(self):
        detector = SimpleNamespace(generalized_model_ready=True, generalized_threshold=float("nan"))
        signals = policy_for(detector)["signals"]
        self.assertTrue(signals["target_flood"]["enabled"])
        for name in set(signals) - {"target_flood"}:
            with self.subTest(signal=name):
                self.assertFalse(signals[name]["enabled"])
                self.assertEqual(signals[name]["conditions"], [])
                self.assertEqual(signals[name]["threshold_summary"], "Unavailable")
