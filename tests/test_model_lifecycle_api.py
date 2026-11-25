import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.model_lifecycle import ModelLifecycle
from tests.capture_test_support import analyze_capture, issue_job_session


_ACTIVE = "random_forest_v3.joblib"
_CANDIDATE = "random_forest_v2.joblib"
_HEADERS = {"X-Netra-Integration-Token": "lifecycle-test-key"}
_CSV = "Flow Duration,Label\n80,BENIGN\n2500,DDoS\n"


class _ForestDetector:
    feature_columns = ["Flow Duration"]
    rf_model = SimpleNamespace(classes_=["BENIGN", "DDoS"])

    def __init__(self, path):
        self.artifact = path.name
        self.model_fingerprints = {"random_forest": {
            "filename": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "feature_count": 1,
        }}
        self.on_predict = None

    def predict_random_forest(self, frame):
        attacks = frame["Flow Duration"].gt(1000) & (self.artifact == _CANDIDATE)
        return attacks.map({False: "BENIGN", True: "DDoS"})

    def predict(self, frame):
        result = pd.DataFrame({"predicted_class": self.predict_random_forest(frame)})
        if self.on_predict is not None:
            self.on_predict()
        return result


class ModelLifecycleApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        models = root / "models"
        results = root / "results"
        models.mkdir()
        results.mkdir()
        for name in (_ACTIVE, _CANDIDATE):
            (models / name).write_text(name, encoding="utf-8")
        self.active = _ForestDetector(models / _ACTIVE)
        self.registry = ModelLifecycle(
            models / "lifecycle.json", model_dir=models,
            default_detector=self.active, loader=_ForestDetector,
        )
        manager = AnalysisJobManager(results, api._process_analysis_job)
        settings = {
            "detector": self.registry, "job_manager": manager,
            "INTEGRATION_TOKEN": _HEADERS["X-Netra-Integration-Token"],
        }
        for name, value in settings.items():
            replacement = patch.object(api, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.addCleanup(manager.close)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.headers = await issue_job_session(self, self.client)

    async def upload(self):
        return await analyze_capture(self, self.client, self.headers, _CSV)

    async def change(self, action, revision, reason, **fields):
        return await self.client.post(f"/models/lifecycle/{action}", headers=_HEADERS, json={
            "expected_revision": revision, "reason": reason, **fields,
        })

    async def test_shadow_promotion_and_rollback_record_model_and_reason(self):
        status = await self.client.get("/models/lifecycle/status")
        self.assertTrue(status.json()["available"])
        self.assertEqual(status.json()["active"]["filename"], _ACTIVE)
        self.assertNotIn("history", status.json())
        self.assertEqual((await self.client.get("/models/lifecycle")).status_code, 403)

        reason = "Review the candidate on the same labeled capture"
        shadow = await self.change("shadow", 0, reason, filename=_CANDIDATE)
        self.assertEqual(shadow.status_code, 200, shadow.text)
        self.assertEqual(shadow.json()["history"][0]["reason"], reason)
        self.assertEqual((await self.change("promote", 0, "Stale revision")).status_code, 409)

        observed = await self.upload()
        monitoring = observed["model_monitoring"]
        self.assertEqual(monitoring["lifecycle_revision"], 1)
        self.assertEqual(monitoring["active"]["filename"], _ACTIVE)
        self.assertEqual(monitoring["shadow"]["filename"], _CANDIDATE)
        self.assertEqual(observed["class_counts"], {"BENIGN": 2})
        self.assertEqual(monitoring["comparison"]["shadow_only_alerts"], 1)
        self.assertEqual(monitoring["comparison"]["shadow_evaluation"]["attack_recall"], 1)
        self.assertEqual(monitoring["drift"]["features"][0]["observed_rows"], 2)

        promoted = await self.change("promote", 1, "Accepted after review")
        self.assertEqual(promoted.status_code, 200, promoted.text)
        self.assertEqual(promoted.json()["previous_active"]["filename"], _ACTIVE)
        new_result = await self.upload()
        self.assertEqual(new_result["class_counts"], {"BENIGN": 1, "DDoS": 1})
        self.assertEqual(new_result["analysis_manifest"]["detector"]["models"]["random_forest"]["filename"], _CANDIDATE)

        rolled_back = await self.change("rollback", 2, "Restore reviewed baseline")
        self.assertEqual(rolled_back.status_code, 200, rolled_back.text)
        self.assertEqual(rolled_back.json()["active"]["filename"], _ACTIVE)
        self.assertEqual([item["action"] for item in rolled_back.json()["history"]], ["select_shadow", "promote", "rollback"])

    async def test_analysis_keeps_the_model_revision_when_promotion_happens_during_scoring(self):
        self.registry.select_shadow(_CANDIDATE, "Prepare candidate", 0)
        self.active.on_predict = lambda: self.registry.promote("Switch after capture started", 1)
        result = await self.upload()
        self.assertEqual(result["class_counts"], {"BENIGN": 2})
        self.assertEqual(result["analysis_manifest"]["lifecycle"]["revision"], 1)
        self.assertEqual(result["model_monitoring"]["comparison"]["compared_rows"], 2)
        self.assertEqual(self.registry.describe()["revision"], 2)
        next_result = await self.upload()
        self.assertEqual(next_result["analysis_manifest"]["lifecycle"]["active"]["filename"], _CANDIDATE)
