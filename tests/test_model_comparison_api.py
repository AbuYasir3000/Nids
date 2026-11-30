"""Exercise Phase 21 comparisons through a managed capture job."""

import csv
import hashlib
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
import numpy as np
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.model_comparison import ResearchComparison
from src.model_comparison_benchmark import COMPARISON_MODEL_LABELS, LEGACY_PRIMARY_ID
from src.serving_bundle import ServingCatalog
from src.training_flow_contract import FEATURE_COLUMNS
from tests.capture_test_support import analyze_capture, issue_job_session


def _capture(*, labeled=True, compatible=True):
    columns = [
        "Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
        "Total Length of Bwd Packets", "Protocol",
    ]
    rows = [
        (80, 1, 0, 20, 0, 6, "BENIGN"),
        (2500, 2, 1, 100, 200, 17, "DDoS"),
        (5000, 2, 1, 100, 200, 1, "Bot"),
        (7500, 2, 1, 25, 75, 17, "unknown"),
    ]
    if not compatible:
        rows = [(*row[:5], 1, row[6]) for row in rows]
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([*columns, "Label"] if labeled else columns)
    writer.writerows(row if labeled else row[:-1] for row in rows)
    return output.getvalue().encode("utf-8")


class _LegacyDetector:
    feature_columns = ["Flow Duration"]

    def predict(self, frame):
        predicted = frame["Flow Duration"].isin([80, 5000]).map({True: "DDoS", False: "BENIGN"})
        return pd.DataFrame({"predicted_class": predicted}, index=frame.index)


class ModelComparisonApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        workspace = Path(directory.name)
        self.catalog = ServingCatalog()
        self.research_directory = workspace / "research-models"
        self.unavailable = set()
        self.models_scored = []
        replacement = patch.object(self.catalog, "load_for_comparison", side_effect=self._fixture_model)
        self.load_candidate = replacement.start()
        self.addCleanup(replacement.stop)
        manager = AnalysisJobManager(workspace / "jobs", api._process_analysis_job)
        self.addCleanup(manager.close)
        settings = {
            "detector": _LegacyDetector(), "job_manager": manager,
            "serving_registry": None, "serving_error": None, "capture_comparison": None,
            "research_comparison": ResearchComparison(self.catalog, self.research_directory),
        }
        for name, value in settings.items():
            replacement = patch.object(api, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.session = await issue_job_session(self, self.client)

    def _fixture_model(self, candidate_id, research_directory):
        self.assertEqual(research_directory, self.research_directory)
        if candidate_id in self.unavailable:
            raise FileNotFoundError("Synthetic missing artifact")
        if candidate_id == self.catalog.protocol["calibration"]["baseline_id"]:
            selection = self.catalog.selection["results"][candidate_id]
            identity = {
                "candidate_id": candidate_id, "sha256": selection["artifact_sha256"],
                "cutoff": selection["cutoff"]["threshold"], "comparison": ">", "score_kind": selection["score_kind"],
            }
        else:
            identity = self.catalog.identity(candidate_id)
        cutoff = identity["cutoff"]

        def score(features):
            self.assertEqual(tuple(features.columns), FEATURE_COLUMNS)
            self.assertEqual(features["flow_duration_us"].tolist(), [80, 2500, 7500])
            self.models_scored.append(candidate_id)
            values = (
                [0.0, 0.0, 0.0] if candidate_id == "always_benign" else
                [cutoff, np.nextafter(cutoff, np.inf), np.nextafter(cutoff, -np.inf)]
            )
            return pd.Series(values, index=features.index)

        return SimpleNamespace(identity=identity, score=score)

    async def _analysis(self, *, labeled=True, compatible=True):
        body = _capture(labeled=labeled, compatible=compatible)
        result = await analyze_capture(self, self.client, self.session, body)
        report = result["model_comparison"]
        self.assertEqual(report["scope"], "upload")
        self.assertEqual(report["population"]["sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(result["model_serving"]["primary_decision_source"], "legacy")
        self.assertEqual(result["flagged_flow_count"], 2)
        models = {model["id"]: model for model in report["models"]}
        self.assertEqual(set(models), set(COMPARISON_MODEL_LABELS))
        return report, models

    async def test_benchmark_uses_frozen_reference_without_loading_artifacts(self):
        response = await self.client.get("/models/comparison/benchmark")
        self.assertEqual(response.status_code, 200, response.text)
        report = response.json()
        self.assertEqual(report["scope"], "development_benchmark")
        self.assertEqual(report["population"]["eligible_rows"], 702_891)
        self.assertEqual(report["reference_sha256"], self.catalog.fingerprints["evaluation_sha256"])
        self.assertEqual({model["id"] for model in report["models"]}, set(COMPARISON_MODEL_LABELS))
        self.load_candidate.assert_not_called()

    async def test_upload_shares_eligible_and_labeled_rows_at_each_locked_cutoff(self):
        report, models = await self._analysis()
        population = report["population"]
        self.assertEqual(population["total_rows"], 4)
        self.assertEqual(population["eligible_rows"], 3)
        self.assertEqual(population["labeled_rows"], 2)
        self.assertEqual(population["exclusions"], {"unsupported_protocol": 1})
        self.assertCountEqual(self.models_scored, [*self.catalog.candidate_ids, "always_benign"])
        for candidate in self.catalog.candidate_ids:
            with self.subTest(candidate=candidate):
                model = models[candidate]
                self.assertEqual(model["status"], "scored")
                self.assertEqual(model["predictions"], {"attack": 1, "benign": 2})
                self.assertEqual(model["metrics"]["confusion_matrix"], [[1, 0], [0, 1]])
                self.assertEqual(model["metrics"]["evaluated_rows"], 2)
                self.assertEqual(model["metrics"]["accuracy"], 1.0)
                self.assertEqual(model["metrics"]["attack_recall"], 1.0)
                self.assertEqual(model["metrics"]["benign_false_positive_rate"], 0.0)
                identity = self.catalog.identity(candidate)
                self.assertEqual(model["artifact_sha256"], identity["sha256"])
                self.assertEqual(model["cutoff"]["threshold"], identity["cutoff"])
                self.assertEqual(model["cutoff"]["comparison"], ">")
        primary = models[LEGACY_PRIMARY_ID]
        self.assertEqual(primary["role"], "primary")
        self.assertEqual(primary["metrics"]["confusion_matrix"], [[0, 1], [1, 0]])
        self.assertEqual(models["always_benign"]["predictions"], {"attack": 0, "benign": 3})

    async def test_missing_artifact_has_no_metrics_or_partial_distribution(self):
        self.unavailable.add("isolation_forest")

        report, models = await self._analysis()

        missing = models["isolation_forest"]
        self.assertEqual(missing["status"], "unavailable")
        self.assertIsNone(missing["metrics"])
        self.assertIsNone(missing["predictions"])
        self.assertNotIn("isolation_forest", self.models_scored)
        self.assertEqual(models["random_forest"]["metrics"]["evaluated_rows"], report["population"]["labeled_rows"])

    async def test_unlabeled_upload_reports_prediction_counts_without_performance_metrics(self):
        report, models = await self._analysis(labeled=False)

        self.assertEqual(report["population"]["labeled_rows"], 0)
        self.assertEqual(report["population"]["eligible_rows"], 3)
        for model in models.values():
            with self.subTest(model=model["id"]):
                self.assertEqual(model["status"], "scored")
                self.assertIsNone(model["metrics"])
                self.assertEqual(sum(model["predictions"].values()), 3)

    async def test_incompatible_capture_has_no_distributions_or_candidate_loads(self):
        report, models = await self._analysis(compatible=False)

        self.assertEqual(report["population"]["eligible_rows"], 0)
        self.assertEqual(report["population"]["labeled_rows"], 0)
        self.assertEqual(report["population"]["exclusions"], {"unsupported_protocol": 4})
        self.load_candidate.assert_not_called()
        for model in models.values():
            with self.subTest(model=model["id"]):
                self.assertEqual(model["status"], "unavailable")
                self.assertIsNone(model["metrics"])
                self.assertIsNone(model["predictions"])
