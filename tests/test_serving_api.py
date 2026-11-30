"""Exercise the serving registry through private managed capture jobs."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.model_comparison import ResearchComparison
from src.serving_bundle import ServingBundle, ServingCatalog
from src.serving_registry import ServingRegistry
from tests.capture_test_support import issue_job_session, submit_capture, wait_for_job


_TOKEN = {"X-Netra-Integration-Token": "serving-test-key"}
_CANDIDATE = "linear_regression"
_CSV = (
    "Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,"
    "Total Length of Bwd Packets,Protocol,Label\n"
    "80,1,0,20,0,6,BENIGN\n"
    "2500,2,1,100,200,17,DDoS\n"
    "2500,2,1,100,200,1,BENIGN\n"
)


class _LegacyDetector:
    feature_columns = ["Flow Duration"]

    def predict(self, frame):
        if hasattr(self, "before_prediction"):
            self.before_prediction()
        return pd.DataFrame({"predicted_class": ["DDoS", "BENIGN", "BENIGN"]}, index=frame.index)


class _FixtureEstimator:
    def __init__(self, cutoff):
        self.cutoff = cutoff

    def predict(self, features):
        return self.cutoff + (features[:, 0] - 80) / 1000


class ServingApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.catalog = ServingCatalog(root / "bundles")
        identity = self.catalog.identity(_CANDIDATE)
        fixture = ServingBundle(identity, SimpleNamespace(
            id=_CANDIDATE, score_kind="continuous_attack_score", estimator=_FixtureEstimator(identity["cutoff"]),
        ))
        self.catalog.installed = lambda: [_CANDIDATE]
        self.catalog.load = lambda candidate_id: fixture if candidate_id == _CANDIDATE else None
        self.state_path = root / "serving.json"
        self.registry = ServingRegistry(self.state_path, self.catalog)
        self.legacy = _LegacyDetector()
        manager = AnalysisJobManager(root, api._process_analysis_job)
        settings = {
            "detector": self.legacy, "job_manager": manager, "capture_comparison": None,
            "research_comparison": ResearchComparison(ServingCatalog(), root / "missing-research-models"),
            "serving_registry": self.registry, "serving_error": None,
            "INTEGRATION_TOKEN": _TOKEN["X-Netra-Integration-Token"],
        }
        for name, value in settings.items():
            replacement = patch.object(api, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.addCleanup(manager.close)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.session = await issue_job_session(self, self.client)

    async def upload(self):
        response = await submit_capture(self.client, self.session, _CSV)
        self.assertEqual(response.status_code, 202, response.text)
        job_id = response.json()["id"]
        job = await wait_for_job(self, self.client, self.session, job_id)
        return job_id, job["result"]

    async def change(self, action, revision, *, headers=_TOKEN, **fields):
        return await self.client.post(f"/models/serving/{action}", headers=headers, json={
            "expected_revision": revision, "actor": "Analyst A", "reason": "Verify the frozen cutoff", **fields,
        })

    async def test_shadow_scores_use_strict_cutoff_and_real_evidence_blocks_promotion(self):
        public = await self.client.get("/models/serving/status")
        self.assertFalse(public.json()["qualification"]["eligible"])
        self.assertNotIn("history", public.json())
        self.assertEqual((await self.client.get("/models/serving")).status_code, 403)
        self.assertEqual((await self.change("shadow", 0, headers={}, candidate_id=_CANDIDATE)).status_code, 403)
        shadow = await self.change("shadow", 0, candidate_id=_CANDIDATE)
        self.assertEqual(shadow.status_code, 200, shadow.text)
        self.assertEqual(shadow.json()["history"][0]["actor"], "Analyst A")
        self.assertEqual((await self.change("shadow", 0, candidate_id=None)).status_code, 409)
        _, observed = await self.upload()
        serving = observed["model_serving"]
        self.assertEqual(serving["primary_decision_source"], "legacy")
        self.assertEqual(serving["shadow_comparison"], {
            "eligible_rows": 2, "unscored_rows": 1, "alert_rows": 1,
            "unscored_reasons": {"unsupported_protocol": 1}, "compared_rows": 2,
            "disagreement_rows": 2, "active_only_alerts": 1, "shadow_only_alerts": 1,
        })
        self.assertEqual([row["is_research_shadow_alert"] for row in observed["results"]], [False, True, None])
        self.assertEqual(observed["flagged_flow_count"], 1)
        rejected = await self.change("promote", 1)
        self.assertEqual(rejected.status_code, 409, rejected.text)
        restored = ServingRegistry(self.state_path, self.catalog)
        self.assertEqual(restored.snapshot().revision, 1)
        self.assertIsNone(restored.snapshot().active)

    async def test_qualified_lifecycle_preserves_running_and_saved_capture_provenance(self):
        # A synthetic qualification result isolates lifecycle transitions from evidence checks.
        self.catalog.qualification = lambda candidate_id=None: {"eligible": True, "reason": "Test fixture"}
        await self.change("shadow", 0, candidate_id=_CANDIDATE)
        self.legacy.before_prediction = lambda: self.registry.change("promote", "Analyst B", "Fixture promotion", 1)
        earlier_id, earlier = await self.upload()
        del self.legacy.before_prediction
        self.assertEqual(earlier["analysis_manifest"]["serving"]["revision"], 1)
        self.assertEqual(earlier["model_serving"]["primary_decision_source"], "legacy")

        active_id, active = await self.upload()
        self.assertEqual(active["model_serving"]["primary_decision_source"], "qualified_candidate")
        self.assertEqual(active["analysis_manifest"]["serving"]["active"], self.catalog.identity(_CANDIDATE))
        self.assertEqual([row["is_primary_model_alert"] for row in active["results"]], [False, True, None])
        self.assertEqual(active["flagged_flow_count"], 1)
        self.assertEqual(active["evidence_summary"]["model_signals"]["primary"], 1)
        comparisons = active["model_comparison"]["models"]
        primary_rows = [model for model in comparisons if model["id"] == _CANDIDATE]
        self.assertEqual(len(primary_rows), 1)
        self.assertEqual(primary_rows[0]["role"], "primary")
        self.assertEqual(primary_rows[0]["predictions"], {"attack": 1, "benign": 1})
        self.assertEqual(primary_rows[0]["metrics"]["accuracy"], 1)

        response = await self.change("rollback", 2)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsNone(response.json()["active"])
        self.assertEqual(response.json()["history"][-1]["before"]["active"]["candidate_id"], _CANDIDATE)
        for job_id, expected in ((earlier_id, earlier), (active_id, active)):
            saved = (await self.client.get(f"/jobs/{job_id}", headers=self.session)).json()["result"]
            self.assertEqual(saved["analysis_manifest"], expected["analysis_manifest"])
        _, later = await self.upload()
        self.assertEqual(later["analysis_manifest"]["serving"]["revision"], 3)
        self.assertEqual(later["model_serving"]["primary_decision_source"], "legacy")

    async def test_failed_primary_bundle_restore_allows_explicit_fallback(self):
        self.catalog.qualification = lambda candidate_id=None: {"eligible": True, "reason": "Test fixture"}
        self.registry.change("shadow", "Analyst A", "Review candidate", 0, candidate_id=_CANDIDATE)
        self.registry.change("promote", "Analyst A", "Fixture promotion", 1)
        with patch.object(self.catalog, "load", side_effect=ValueError("Damaged artifact")):
            restored = ServingRegistry(self.state_path, self.catalog)
            with patch.object(api, "serving_registry", restored):
                status = await self.client.get("/models/serving/status")
                self.assertEqual(status.json()["active"]["candidate_id"], _CANDIDATE)
                self.assertTrue(status.json()["can_rollback"])
                self.assertFalse((await self.client.get("/health")).json()["detector_ready"])
                self.assertEqual((await submit_capture(self.client, self.session, _CSV)).status_code, 503)
                response = await self.change("rollback", 2)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue((await self.client.get("/health")).json()["detector_ready"])
                _, result = await self.upload()
                self.assertEqual(result["model_serving"]["primary_decision_source"], "legacy")
