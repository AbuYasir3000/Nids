"""Check frozen and synthetic independent evidence against the promotion gate."""

from copy import deepcopy
import unittest

from src.serving_bundle import ServingCatalog
from src.serving_qualification import promotion_qualification


class ServingQualificationTests(unittest.TestCase):
    def setUp(self):
        catalog = ServingCatalog()
        self.candidate_id = "boosted_trees"
        identity = catalog.identity(self.candidate_id)
        self.assertFalse(catalog.qualification(self.candidate_id)["eligible"])
        self.arguments = {
            "artifact_sha256": identity["sha256"], "cutoff": identity["cutoff"],
            "protocol": catalog.protocol, "selection": deepcopy(catalog.selection),
            "evaluation": deepcopy(catalog.evaluation), "fingerprints": catalog.fingerprints,
        }
        selection = self.arguments["selection"]
        selection["nominee"] = self.candidate_id
        selection["selection_status"] = "nominated"
        selection["results"][self.candidate_id]["metrics"]["confusion_matrix"] = [[456_308, 3], [1300, 916]]
        evaluation = self.arguments["evaluation"]
        evaluation["phase18_nominee"] = self.candidate_id
        evaluation["promotion_status"] = "independent_confirmation_complete"
        self.groups = {f"fixture-recording-{idx}": [10_000 - idx, idx, 80 - idx, 20 + idx] for idx in range(10)}
        rows = sum(map(sum, self.groups.values()))
        self.confirmation = {
            **catalog.fingerprints,
            "candidate_id": self.candidate_id, "artifact_sha256": identity["sha256"],
            "comparison": ">", "cutoff": identity["cutoff"],
            "source_sha256": {"fixture.csv": "c" * 64}, "score_sha256": "d" * 64, "eligible_rows": rows,
            "admission": dict.fromkeys(("source_fingerprints", "shared_feature_parity", "original_recording_lineage",
                                        "independence", "label_eligibility"), True),
            "recording_confusion_counts": self.groups, "unresolved_subgroups": [],
        }
        self.external = evaluation["external"]
        self.external.update(status="confirmed", rows_scored=rows, confirmation=self.confirmation)

    def qualify(self):
        return promotion_qualification(self.candidate_id, **self.arguments)

    def test_confirmed_evidence_meets_both_group_bounds(self):
        result = self.qualify()
        self.assertTrue(result["eligible"], result)
        self.assertEqual(result["recording_groups"]["scored"], 10)
        self.assertGreaterEqual(result["attack_recall"]["interval"][0], 0.10)
        self.assertLessEqual(result["benign_false_alert_rate"]["interval"][1], 0.001)

    def test_confirmation_cannot_change_cutoff_or_artifact(self):
        for field, invalid in (("comparison", ">="), ("cutoff", 0), ("artifact_sha256", "a" * 64),
                               ("contract_sha256", "a" * 64)):
            with self.subTest(field=field):
                original = self.confirmation[field]
                self.confirmation[field] = invalid
                self.assertFalse(self.qualify()["eligible"])
                self.confirmation[field] = original

    def test_capture_rows_must_match_qualified_groups(self):
        group = self.groups.pop("fixture-recording-0")
        self.assertIn("coverage", self.qualify()["reason"])
        self.groups["cic-ids2017/2017-07-07"] = group
        self.assertIn("overlapping", self.qualify()["reason"])
        del self.groups["cic-ids2017/2017-07-07"]
        self.confirmation["eligible_rows"] -= sum(group)
        self.external["rows_scored"] -= sum(group)
        self.assertIn("uncertainty", self.qualify()["reason"])

    def test_observed_pass_is_insufficient_when_upper_interval_exceeds_cap(self):
        # One recording yields a measured pooled rate of 0.0009 and an upper interval above 0.001.
        self.groups.update({f"fixture-recording-{idx}": [10_000, 0, 80 - idx, 20 + idx] for idx in range(10)})
        self.groups["fixture-recording-9"][:2] = [9_910, 90]
        result = self.qualify()
        self.assertFalse(result["eligible"])
        self.assertIn("upper interval endpoint", result["reason"])
