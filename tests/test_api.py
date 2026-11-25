import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

import httpx
import pandas as pd
from types import SimpleNamespace

import api
from src.analysis_jobs import AnalysisJobManager
from src.capture_model_comparison import CaptureModelComparison
from tests.capture_test_support import analyze_capture, issue_job_session, submit_capture, wait_for_job


class FakeDetector:
    generalized_model_ready = True
    generalized_threshold = 0.8
    feature_columns = ["feature_a"]
    source_burst_threshold = 1

    def __init__(self):
        self.rf_model = SimpleNamespace(classes_=["BENIGN", "DDoS"])
        self.if_model = SimpleNamespace(offset_=-0.5)

        self.received = None

    def predict(self, frame):
        self.received = frame.copy()
        return pd.DataFrame(
            {
                "predicted_class": self.rf_model.classes_[: len(frame)],
                "is_anomaly": [False, True][: len(frame)],
                "anomaly_score": [0.2, -0.3][: len(frame)],
                "generalized_attack_probability": [0.2, 0.95][: len(frame)],
                "is_generalized_attack": [False, True][: len(frame)],
                "is_high_rate_multiport_activity": [True, True][: len(frame)],
                "is_source_burst_alert": [True, True][: len(frame)],
                "source_ip": ["10.0.0.1", "10.0.0.1"][: len(frame)],
                "flow_identifier": ["flow-000001", "flow-000002"][: len(frame)],
                "unique_destination_ports_per_source_minute": [1, 55][: len(frame)],
                "unique_destination_ips_per_source_minute": [1, 1][: len(frame)],
                "hybrid_status": [
                    "No anomaly detected",
                    "Suspicious - generalized attack alert",
                ][: len(frame)],
            }
        )


class FixedScoreEstimator:
    def __init__(self, offset):
        self.offset = offset

    def predict(self, values):
        return (values[:, 0] - self.offset).clip(0, 1)

    def predict_proba(self, values):
        attack = self.predict(values)
        return pd.DataFrame({"benign": 1 - attack, "attack": attack}).to_numpy()


class ApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.detector = FakeDetector()
        manager = AnalysisJobManager(Path(self.temp_dir.name) / "jobs", api._process_analysis_job)
        comparison = CaptureModelComparison(
            ("feature_a",),
            {
                "random_forest": FixedScoreEstimator(1),
                "linear_regression": FixedScoreEstimator(2),
                "deep_learning": FixedScoreEstimator(0),
            },
            "a" * 64,
        )
        for name, value in {
            "job_manager": manager, "detector": self.detector, "capture_comparison": comparison,
        }.items():
            replacement = patch.object(api, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.addCleanup(manager.close)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api.app),
            base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)
        self.headers = await issue_job_session(self, self.client)

    async def test_health_reports_detector_readiness(self):
        response = await self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["detector_ready"])
        self.assertTrue(response.json()["generalized_model_ready"])
        self.assertTrue(response.json()["capture_comparison_ready"])

    async def test_analysis_excludes_labels_and_reports_generalized_metrics(self):
        csv = (
            "feature_a,Label,Source IP,Timestamp,Destination IP,Destination Port\n"
            "1, benign ,10.0.0.1,2020-01-01 00:00:01,192.0.2.1,80\n"
            "2,ddos,10.0.0.1,2020-01-01 00:00:02,192.0.2.1,81\n"
        )
        payload = await analyze_capture(self, self.client, self.headers, csv)
        self.assertEqual(payload["total_flows"], 2)
        self.assertEqual(payload["anomaly_count"], 1)
        self.assertEqual(payload["generalized_attack_count"], 1)
        self.assertEqual(payload["model_generalized_attack_count"], 1)
        self.assertEqual(payload["flagged_flow_count"], 1)
        self.assertIn("not deduplicated incidents", payload["counting_note"])
        findings = payload["behavioral_findings"]
        self.assertEqual(findings["source_burst_event_count"], 1)
        self.assertEqual(findings["source_burst_flow_count"], 2)
        self.assertEqual(findings["high_rate_multiport_event_count"], 1)
        self.assertEqual(findings["events"][0]["flow_count"], 2)
        self.assertEqual(findings["events"][0]["top_destination_ips"][0]["destination_ip"], "192.0.2.1")
        self.assertEqual(payload["preview_rows"], 2)
        self.assertNotIn("Label", self.detector.received.columns)
        self.assertEqual(payload["evaluation"]["evaluated_rows"], 2)
        self.assertEqual(payload["evaluation"]["accuracy"], 1.0)
        self.assertEqual(payload["evaluation"]["unsupported_actual_label_counts"], {})
        self.assertEqual(payload["generalization_evaluation"]["recall_attack"], 1.0)
        self.assertEqual(payload["analysis_manifest"]["capture"], {
            "filename": "flows.csv", "format": "csv", "total_flows": 2,
            "sha256": hashlib.sha256(csv.encode()).hexdigest(),
        })
        summary = payload["evaluation_summary"]
        self.assertEqual(summary["ground_truth"]["labeled_rows"], 2)
        self.assertEqual(summary["signals"]["binary_classifier"]["threshold"], 0.8)
        self.assertEqual(summary["signals"]["random_forest"]["confusion_matrix"], [[1, 0], [0, 1]])

        policy = payload["detection_policy"]
        self.assertEqual(policy["version"], "netra-detection-policy-v1")
        self.assertEqual(payload["analysis_manifest"]["policy"], {
            "version": policy["version"], "sha256": policy["sha256"],
        })
        self.assertEqual(policy["signals"]["binary_classifier"]["conditions"], [
            {"metric": "Attack score", "operator": ">", "value": 0.8},
        ])
        policy_evaluation = policy["evaluation"]
        signals = policy_evaluation["signals"]
        self.assertEqual(signals["random_forest"]["attack_recall"], 1.0)
        self.assertEqual(signals["source_burst"]["benign_false_positive_rate"], 1.0)
        self.assertEqual(signals["target_flood"]["eligible_rows"], 0)
        self.assertIsNone(signals["target_flood"]["benign_false_positive_rate"])
        rf_binary = next(pair for pair in policy_evaluation["disagreements"] if pair["right"] == "binary_classifier")
        self.assertEqual(rf_binary["compared_rows"], 2)
        self.assertEqual(rf_binary["disagreement_rows"], 0)

        comparison = payload["capture_model_comparison"]
        self.assertEqual(comparison["status"], "available")
        self.assertEqual(comparison["labeled_flows"], 2)
        self.assertEqual(
            {name: model["evaluation"]["accuracy"] for name, model in comparison["models"].items()},
            {"random_forest": 1.0, "linear_regression": 0.5, "deep_learning": 0.5},
        )

        download_url = payload["download_url"]
        self.assertEqual((await self.client.get(download_url)).status_code, 401)
        other = await issue_job_session(self, self.client)
        self.assertEqual((await self.client.get(download_url, headers=other)).status_code, 404)
        download = await self.client.get(download_url, headers=self.headers)
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.headers["Cache-Control"], "no-store")
        self.assertIn("predicted_class", download.text)
        self.assertIn("is_generalized_attack", download.text)
        self.assertIn("is_high_rate_multiport_activity", download.text)
        self.assertIn("actual_class_for_evaluation", download.text)

    async def test_pcap_manifest_fingerprints_original_capture(self):
        capture = b"raw packet capture fixture"
        converted = b"feature_a\n1\n"

        def convert(input_path, output_path, checkpoint):
            checkpoint("converting")
            self.assertEqual(input_path.read_bytes(), capture)
            output_path.write_bytes(converted)

        with patch.object(api, "_convert_job_capture", side_effect=convert):
            payload = await analyze_capture(
                self, self.client, self.headers, capture, filename=r"C:\private\flows.pcapng",
            )
        manifest = payload["analysis_manifest"]
        self.assertEqual(manifest["capture"], {
            "filename": "flows.pcapng", "format": "pcapng", "total_flows": 1,
            "sha256": hashlib.sha256(capture).hexdigest(),
        })
        self.assertEqual(manifest["detector"]["extractor"]["name"], "CICFlowMeter")
        self.assertEqual(payload["evaluation_summary"]["ground_truth"]["unlabeled_rows"], 1)
        policy_evaluation = payload["detection_policy"]["evaluation"]
        self.assertEqual(policy_evaluation["labeled_flows"], 0)
        self.assertIsNone(policy_evaluation["signals"]["random_forest"]["attack_recall"])
        self.assertTrue(all(pair["compared_rows"] == 1 for pair in policy_evaluation["disagreements"]))
        comparison = payload["capture_model_comparison"]
        self.assertEqual(comparison["status"], "available")
        self.assertEqual(comparison["labeled_flows"], 0)
        self.assertEqual(len(comparison["models"]), 3)
        for model in comparison["models"].values():
            self.assertEqual(model["predicted_benign"] + model["predicted_attack"], 1)
            self.assertIsNone(model["evaluation"])

    async def test_capture_analysis_still_returns_results_when_comparison_is_unavailable(self):
        with patch.object(api, "capture_comparison", None):
            payload = await analyze_capture(self, self.client, self.headers, "feature_a\n1\n")
        self.assertEqual(payload["class_counts"], {"BENIGN": 1})
        self.assertEqual(payload["capture_model_comparison"]["status"], "unavailable")

    async def test_sample_manifest_fingerprints_the_converted_snapshot(self):
        sample_dir = Path(self.temp_dir.name)
        sample_path = sample_dir / "benign_only.pcap"
        capture = b"packaged capture fixture"
        sample_path.write_bytes(capture)

        def convert(input_path, output_path, checkpoint):
            checkpoint("converting")
            self.assertEqual(input_path.read_bytes(), capture)
            sample_path.write_bytes(b"replacement sample")
            output_path.write_text("feature_a\n1\n")

        with patch.object(api, "TEST_PCAPS_DIR", sample_dir), patch.object(
            api, "_convert_job_capture", side_effect=convert
        ):
            response = await self.client.post("/jobs/samples/benign_only", headers=self.headers)
            self.assertEqual(response.status_code, 202, response.text)
            job = await wait_for_job(self, self.client, self.headers, response.json()["id"])

        manifest = job["result"]["analysis_manifest"]
        self.assertEqual(manifest["capture"]["sha256"], hashlib.sha256(capture).hexdigest())

    async def test_rejects_conflicting_required_headers(self):
        response = await submit_capture(self.client, self.headers, "feature_a,Feature_A\n1,2\n")
        self.assertEqual(response.status_code, 202, response.text)
        job = await wait_for_job(
            self, self.client, self.headers, response.json()["id"], state="failed",
        )
        self.assertIn("Conflicting flow columns", job["error"])
        self.assertIsNone(self.detector.received)

    async def test_matches_legacy_windows_labels_to_saved_classes(self):
        self.detector.rf_model.classes_ = ["BENIGN", "Web Attack  XSS"]
        payload = await analyze_capture(
            self, self.client, self.headers, b"feature_a,label\n1,BENIGN\n2,Web Attack \x96 XSS\n",
        )
        self.assertEqual(payload["results"][1]["actual_class_for_evaluation"], "Web Attack – XSS")
        self.assertEqual(payload["evaluation"]["unsupported_actual_label_counts"], {})
        self.assertEqual(payload["evaluation"]["accuracy"], 1.0)

    async def test_rejects_non_csv_upload(self):
        response = await submit_capture(self.client, self.headers, "data", filename="flows.txt")
        self.assertEqual(response.status_code, 400)

    async def test_rejects_csv_missing_required_model_features(self):
        self.detector.feature_columns = ["feature_a", "feature_b"]
        response = await submit_capture(self.client, self.headers, "feature_a\n1\n")
        self.assertEqual(response.status_code, 202, response.text)
        job = await wait_for_job(
            self, self.client, self.headers, response.json()["id"], state="failed",
        )
        self.assertIn("feature_b", job["error"])

    async def test_returns_service_unavailable_when_models_are_missing(self):
        with patch.object(api, "detector", None), patch.object(
            api, "detector_error", "FileNotFoundError: models missing"
        ):
            response = await submit_capture(self.client, self.headers, "feature_a\n1\n")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("FileNotFoundError", response.text)

    async def test_retired_routes_do_not_consume_uploads_or_access_evidence(self):
        body_read = False

        async def body():
            nonlocal body_read
            body_read = True
            yield b"--phase13-fixture--\r\n"

        with patch.object(api, "TEST_PCAPS_DIR", Path(self.temp_dir.name) / "samples"):
            for path in ("/analyze", "/analyze-csv", "/analyze-pcap", "/analyze-sample/benign_only"):
                with self.subTest(path=path):
                    response = await self.client.post(
                        path, content=body(), headers={"Content-Type": "multipart/form-data; boundary=phase13-fixture"},
                    )
                    self.assertEqual(response.status_code, 410, response.text)
        self.assertFalse(body_read)

        analysis_id = uuid4()
        base = f"/analyses/{analysis_id}"
        artifact_root = MagicMock(spec=Path)
        with patch.object(api, "RESULTS_DIR", artifact_root):
            for path in (
                f"/download/{analysis_id}", "/download/not-a-uuid",
                f"{base}/flows", f"{base}/events", f"{base}/incidents",
                f"{base}/incidents/incident-000001", f"{base}/incidents/incident-000001/flows",
                f"{base}/replay", f"{base}/replay/windows/0",
            ):
                with self.subTest(path=path):
                    response = await self.client.get(path)
                    self.assertEqual(response.status_code, 410, response.text)
        self.assertEqual(artifact_root.mock_calls, [])


if __name__ == "__main__":
    unittest.main()
