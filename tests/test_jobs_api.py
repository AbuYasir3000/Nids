import asyncio
import hashlib
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager


CAPTURE = b"feature_a\n1\n"
WAIT_TIMEOUT = 3


class OneClassDetector:
    feature_columns = ["feature_a"]

    def predict(self, frame):
        return pd.DataFrame({"predicted_class": ["BENIGN"] * len(frame)})


class AnalysisJobApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.storage = root / "jobs"
        legacy = root / "legacy"
        legacy.mkdir()
        self.patch_api("RESULTS_DIR", legacy)
        self.patch_api("detector", object())
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api.app),
            base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)
        self.started = threading.Event()
        self.release = threading.Event()
        self.work_dir = None
        self.upload_path = None
        self.now = 1_700_000_000.0

    def patch_api(self, name, value):
        replacement = patch.object(api, name, value)
        replacement.start()
        self.addCleanup(replacement.stop)

    def start_manager(self, *, blocked=False, fail=False, use_pipeline=False, **limits):
        def process(upload_path, original_filename, analysis_id, work_dir, checkpoint):
            self.upload_path = upload_path
            self.work_dir = work_dir
            if use_pipeline:
                return api._process_analysis_job(
                    upload_path, original_filename, analysis_id, work_dir, checkpoint
                )
            checkpoint("analyzing")
            if upload_path.read_bytes() != CAPTURE:
                raise ValueError("The queued job did not receive the complete fixture.")
            for suffix in (".csv", ".sqlite3"):
                (work_dir / f"{analysis_id}{suffix}").write_bytes(b"partial analysis")
            self.started.set()
            if blocked and not self.release.wait(WAIT_TIMEOUT * 2):
                raise TimeoutError("The test did not release its worker.")
            if fail:
                raise RuntimeError(f"Unexpected error processing {upload_path}")
            checkpoint("saving")
            return {
                "analysis_id": analysis_id,
                "filename": original_filename,
                "total_flows": 1,
                "download_url": f"/download/{analysis_id}",
            }

        manager = AnalysisJobManager(
            self.storage, process, clock=lambda: self.now, **limits
        )
        if use_pipeline:
            self.patch_api("detector", OneClassDetector())
        self.patch_api("job_manager", manager)
        self.addCleanup(manager.close)
        self.addCleanup(self.release.set)
        return manager

    async def session(self):
        response = await self.client.post("/jobs/session")
        self.assertTrue(response.is_success, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        token = response.json()["token"]
        self.assertTrue(token)
        return {"Authorization": f"Bearer {token}"}

    async def submit(self, headers, *, content=CAPTURE, filename="flows.csv", submission_id=None):
        params = {"filename": filename}
        if submission_id is not None:
            params["submission_id"] = submission_id
        return await self.client.post(
            "/jobs", params=params,
            headers={**headers, "Content-Type": "application/octet-stream"},
            content=content,
        )

    async def accepted_job(self, headers):
        response = await self.submit(headers)
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()["id"]

    async def wait_for_state(self, job_id, headers, state):
        deadline = asyncio.get_running_loop().time() + WAIT_TIMEOUT
        while True:
            response = await self.client.get(f"/jobs/{job_id}", headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            job = response.json()
            if job["state"] == state:
                return job
            if (
                job["state"] in {"completed", "failed", "canceled"}
                or asyncio.get_running_loop().time() >= deadline
            ):
                self.fail(f"Expected {state}, got {job}")
            await asyncio.sleep(0.01)

    async def test_completed_analysis_and_its_artifacts_belong_to_the_submitting_session(self):
        self.start_manager(use_pipeline=True)
        owner, other = await self.session(), await self.session()
        self.assertNotEqual(owner, other)
        self.assertEqual((await self.submit({})).status_code, 401)
        self.assertEqual(
            (await self.submit({"Authorization": "Bearer invalid"})).status_code, 401
        )
        job_id = await self.accepted_job(owner)
        job = await self.wait_for_state(job_id, owner, "completed")
        result = job["result"]
        self.assertEqual(result["filename"], "flows.csv")
        self.assertEqual(result["total_flows"], 1)
        self.assertFalse(self.upload_path.exists())
        manifest = result["analysis_manifest"]
        self.assertEqual(manifest["capture"]["sha256"], hashlib.sha256(CAPTURE).hexdigest())
        self.assertIsNone(manifest["detector"]["extractor"])
        signal = result["evaluation_summary"]["signals"]["random_forest"]
        self.assertEqual(signal["evaluated_rows"], 0)
        self.assertIsNone(signal["attack_recall"])

        path = f"/jobs/{job_id}"
        self.assertEqual(result["download_url"], f"{path}/download")
        self.assertEqual(result["evidence_base"], path)
        for resource in ("", "/download", "/flows", "/events"):
            with self.subTest(resource=resource):
                self.assertEqual((await self.client.get(path + resource)).status_code, 401)
                self.assertEqual(
                    (await self.client.get(path + resource, headers=other)).status_code, 404
                )
                owned_response = await self.client.get(path + resource, headers=owner)
                self.assertEqual(owned_response.status_code, 200)
                self.assertEqual(owned_response.headers["cache-control"], "no-store")
        self.assertEqual((await self.client.delete(path, headers=other)).status_code, 404)
        flow_page = await self.client.get(f"{path}/flows", params={"q": "benign"}, headers=owner)
        self.assertEqual(flow_page.json()["rows"][0]["predicted_class"], "BENIGN")
        download = await self.client.get(result["download_url"], headers=owner)
        self.assertIn("BENIGN", download.text)

        for legacy_path in (
            f"/download/{result['analysis_id']}",
            f"/analyses/{result['analysis_id']}/flows",
            f"/analyses/{result['analysis_id']}/events",
        ):
            self.assertEqual((await self.client.get(legacy_path)).status_code, 410)

    async def test_managed_pcap_manifest_fingerprints_original_capture(self):
        self.start_manager(use_pipeline=True)
        owner = await self.session()
        capture = b"raw capture for managed analysis"

        def convert(input_path, output_path, checkpoint):
            checkpoint("converting")
            self.assertEqual(input_path.read_bytes(), capture)
            output_path.write_bytes(CAPTURE)

        with patch.object(api, "_convert_job_capture", side_effect=convert):
            response = await self.submit(owner, content=capture, filename="flows.pcap")
            self.assertEqual(response.status_code, 202, response.text)
            job = await self.wait_for_state(response.json()["id"], owner, "completed")

        manifest = job["result"]["analysis_manifest"]
        self.assertEqual(manifest["capture"]["sha256"], hashlib.sha256(capture).hexdigest())
        self.assertEqual(manifest["capture"]["format"], "pcap")
        self.assertEqual(manifest["detector"]["extractor"]["name"], "CICFlowMeter")

    async def test_committed_submission_recovers_and_deduplicates_without_reading_a_retry(self):
        self.start_manager(blocked=True, max_pending=0, result_ttl=2)
        owner, other = await self.session(), await self.session()
        submission_id = str(uuid4())
        path = f"/jobs/submissions/{submission_id}"
        self.assertEqual((await self.client.get(path, headers=owner)).status_code, 404)
        accepted = await self.submit(owner, submission_id=submission_id)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        job_id = accepted.json()["id"]
        self.assertTrue(accepted.json()["upload_committed"])
        self.assertTrue(await asyncio.to_thread(self.started.wait, WAIT_TIMEOUT))

        recovery = await self.client.get(path, headers=owner)
        self.assertEqual(recovery.status_code, 200, recovery.text)
        self.assertEqual(recovery.headers["cache-control"], "no-store")
        self.assertEqual(recovery.json()["id"], job_id)
        self.assertTrue(recovery.json()["upload_committed"])
        self.assertEqual((await self.client.get(path)).status_code, 401)
        self.assertEqual((await self.client.get(path, headers=other)).status_code, 404)

        retry_body_read = False

        async def retry_body():
            nonlocal retry_body_read
            retry_body_read = True
            yield CAPTURE

        retry = await self.submit(owner, submission_id=submission_id, content=retry_body())
        self.assertEqual(retry.status_code, 202, retry.text)
        self.assertEqual(retry.json()["id"], job_id)
        self.assertTrue(retry.json()["upload_committed"])
        self.assertFalse(retry_body_read)
        conflicting = await self.submit(owner, submission_id=submission_id, filename="different.csv")
        self.assertEqual(conflicting.status_code, 409)

        self.release.set()
        await self.wait_for_state(job_id, owner, "completed")
        retry_after_completion = await self.submit(owner, submission_id=submission_id)
        self.assertEqual(retry_after_completion.status_code, 202)
        self.assertEqual(retry_after_completion.json()["id"], job_id)
        self.assertEqual(retry_after_completion.json()["state"], "completed")

        self.now += 3
        self.assertEqual((await self.client.get(path, headers=owner)).status_code, 404)

    async def test_in_progress_submission_releases_its_key_after_an_empty_upload(self):
        self.start_manager(max_pending=0)
        owner = await self.session()
        submission_id = str(uuid4())
        path = f"/jobs/submissions/{submission_id}"
        uploading = asyncio.Event()
        finish_upload = asyncio.Event()

        async def empty_upload():
            uploading.set()
            await finish_upload.wait()
            yield b""

        pending = asyncio.create_task(self.submit(owner, submission_id=submission_id, content=empty_upload()))
        try:
            await asyncio.wait_for(uploading.wait(), timeout=WAIT_TIMEOUT)
            in_progress = await self.client.get(path, headers=owner)
            self.assertEqual(in_progress.status_code, 200, in_progress.text)
            self.assertEqual(in_progress.json()["state"], "uploading")
            self.assertFalse(in_progress.json()["upload_committed"])
            original_job = in_progress.json()["id"]
            retry = await self.submit(owner, submission_id=submission_id)
            self.assertEqual(retry.status_code, 409, retry.text)
        finally:
            finish_upload.set()
            failed = await pending
        self.assertEqual(failed.status_code, 400, failed.text)
        self.assertEqual((await self.client.get(path, headers=owner)).status_code, 404)

        accepted = await self.submit(owner, submission_id=submission_id)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        self.assertNotEqual(accepted.json()["id"], original_job)
        self.assertTrue(accepted.json()["upload_committed"])
        await self.wait_for_state(accepted.json()["id"], owner, "completed")

    async def test_sample_submission_uses_the_same_owner_scoped_recovery(self):
        self.start_manager()
        sample_dir = self.storage.parent / "samples"
        sample_dir.mkdir()
        capture = sample_dir / "benign_only.pcap"
        capture.write_bytes(CAPTURE)
        self.patch_api("TEST_PCAPS_DIR", sample_dir)
        owner, other = await self.session(), await self.session()
        submission_id = str(uuid4())
        url = "/jobs/samples/benign_only"
        params = {"submission_id": submission_id}
        accepted = await self.client.post(url, params=params, headers=owner)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        job_id = accepted.json()["id"]
        await self.wait_for_state(job_id, owner, "completed")

        recovery = await self.client.get(f"/jobs/submissions/{submission_id}", headers=owner)
        self.assertEqual(recovery.json()["id"], job_id)
        self.assertTrue(recovery.json()["upload_committed"])
        capture.unlink()
        retried = await self.client.post(url, params=params, headers=owner)
        self.assertEqual(retried.status_code, 202, retried.text)
        self.assertEqual(retried.json()["id"], job_id)
        conflicting = await self.submit(owner, submission_id=submission_id, filename="benign_only.pcap")
        self.assertEqual(conflicting.status_code, 409)
        unrelated = await self.submit(other, submission_id=submission_id)
        self.assertEqual(unrelated.status_code, 202, unrelated.text)
        self.assertNotEqual(unrelated.json()["id"], job_id)

    async def test_incident_feedback_is_private_and_retry_safe(self):
        self.start_manager(use_pipeline=True)

        class FlagDetector(OneClassDetector):
            def predict(self, frame):
                return pd.DataFrame({"predicted_class": frame["feature_a"].map({1: "DDoS", 2: "BENIGN"})})

        self.patch_api("detector", FlagDetector())
        owner, other = await self.session(), await self.session()
        content = (
            "feature_a,Source IP,Destination IP,Timestamp\n"
            "1,192.0.2.1,198.51.100.2,2020-01-01 00:00:01\n"
            "1,192.0.2.1,198.51.100.2,2020-01-01 00:00:59\n"
            "2,192.0.2.1,198.51.100.2,2020-01-01 00:01:01\n"
        ).encode()
        submitted = await self.submit(owner, content=content)
        self.assertEqual(submitted.status_code, 202, submitted.text)
        job_id = submitted.json()["id"]
        await self.wait_for_state(job_id, owner, "completed")

        base = f"/jobs/{job_id}/incidents"
        listing = await self.client.get(base, headers=owner)
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertEqual(listing.json()["total"], 1)
        incident = listing.json()["incidents"][0]
        detail_path = f"{base}/{incident['incident_id']}"
        feedback_path = f"{detail_path}/feedback"
        body = {"disposition": "needs_review", "note": "Check context", "submission_id": str(uuid4())}

        for resource in (base, detail_path, f"{detail_path}/flows"):
            with self.subTest(resource=resource):
                self.assertEqual((await self.client.get(resource)).status_code, 401)
                self.assertEqual((await self.client.get(resource, headers=other)).status_code, 404)
        unauthorized = await self.client.post(feedback_path, headers=other, json=body)
        self.assertEqual(unauthorized.status_code, 404)
        self.assertEqual(unauthorized.headers["cache-control"], "no-store")

        first = await self.client.post(feedback_path, headers=owner, json=body)
        self.assertEqual(first.status_code, 200, first.text)
        retry = await self.client.post(feedback_path, headers=owner, json=body)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertEqual(retry.json(), first.json())
        conflict = await self.client.post(feedback_path, headers=owner, json={**body, "note": "Changed"})
        self.assertEqual(conflict.status_code, 409)

        confirmed = {"disposition": "confirmed", "note": "Reviewed the two flows", "submission_id": str(uuid4())}
        second = await self.client.post(feedback_path, headers=owner, json=confirmed)
        self.assertEqual(second.status_code, 200, second.text)
        latest = await self.client.get(detail_path, headers=owner, params={"review_limit": 1})
        self.assertEqual(latest.status_code, 200, latest.text)
        self.assertEqual(latest.json()["review_status"], "confirmed")
        self.assertEqual(latest.json()["review_total"], 2)
        self.assertEqual(latest.json()["reviews"], [second.json()])
        older = await self.client.get(detail_path, headers=owner, params={"review_limit": 1, "review_offset": 1})
        self.assertEqual(older.json()["reviews"], [first.json()])

        flow_page = await self.client.get(f"{detail_path}/flows", headers=owner)
        self.assertEqual(flow_page.status_code, 200, flow_page.text)
        self.assertEqual([row["flow_number"] for row in flow_page.json()["rows"]], [1, 2])

    async def test_file_limit_applies_to_streams_without_content_length(self):
        self.start_manager(max_per_owner=1, max_upload_bytes=16)
        self.patch_api("MAX_JOB_UPLOAD_BYTES", 16)
        owner = await self.session()
        self.assertEqual((await self.submit(owner, content=b"x" * 17)).status_code, 413)

        async def oversized_stream():
            yield b"x" * 8
            yield b"y" * 9

        streamed = await self.submit(owner, content=oversized_stream())
        self.assertEqual(streamed.status_code, 413, streamed.text)
        self.assertFalse(self.started.is_set())
        self.assertFalse(any(path.is_file() for path in self.storage.rglob("*")))
        self.assertEqual((await self.submit(owner, filename="flows.txt")).status_code, 400)

        job_id = await self.accepted_job(owner)
        await self.wait_for_state(job_id, owner, "completed")

    async def test_stalled_upload_times_out_and_releases_the_queue_slot(self):
        self.start_manager(max_pending=0, max_per_owner=1)
        self.patch_api("MAX_JOB_UPLOAD_SECONDS", 0.05)
        owner = await self.session()

        async def stalled_stream():
            yield CAPTURE[:4]
            await asyncio.Event().wait()

        response = await self.submit(owner, content=stalled_stream())
        self.assertEqual(response.status_code, 408, response.text)
        self.assertFalse(self.started.is_set())
        self.assertFalse(any(path.is_file() for path in self.storage.rglob("*")))

        job_id = await self.accepted_job(owner)
        await self.wait_for_state(job_id, owner, "completed")

    async def test_active_and_queued_jobs_are_bounded_across_sessions(self):
        self.start_manager(blocked=True, max_pending=1, max_per_owner=1)
        owner, other, third = await self.session(), await self.session(), await self.session()
        await self.accepted_job(owner)
        self.assertTrue(await asyncio.to_thread(self.started.wait, WAIT_TIMEOUT))
        self.assertEqual((await self.submit(owner)).status_code, 429)

        queued_id = await self.accepted_job(other)
        await self.wait_for_state(queued_id, other, "queued")
        self.assertEqual((await self.submit(third)).status_code, 429)

        response = await self.client.delete(f"/jobs/{queued_id}", headers=other)
        self.assertEqual(response.status_code, 200, response.text)
        await self.wait_for_state(queued_id, other, "canceled")
        self.assertFalse((self.work_dir.parent / queued_id).exists())
        self.assertEqual(
            (await self.client.get(f"/jobs/{queued_id}/download", headers=other)).status_code,
            404,
        )
        next_id = await self.accepted_job(third)
        self.release.set()
        await self.wait_for_state(next_id, third, "completed")

    async def test_running_cancellation_discards_unpublished_artifacts(self):
        self.start_manager(blocked=True)
        owner = await self.session()
        job_id = await self.accepted_job(owner)
        self.assertTrue(await asyncio.to_thread(self.started.wait, WAIT_TIMEOUT))
        await self.wait_for_state(job_id, owner, "running")
        self.assertTrue(self.upload_path.exists())

        path = f"/jobs/{job_id}"
        response = await self.client.delete(path, headers=owner)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["state"], "canceling")
        self.release.set()
        canceled = await self.wait_for_state(job_id, owner, "canceled")
        self.assertIsNone(canceled.get("result"))
        self.assertFalse(self.upload_path.exists())
        self.assertFalse(any(self.work_dir.glob("*.csv")))
        self.assertFalse(any(self.work_dir.glob("*.sqlite3")))
        self.assertEqual((await self.client.get(f"{path}/download", headers=owner)).status_code, 404)

    async def test_expired_jobs_and_their_private_artifacts_are_removed(self):
        self.start_manager(result_ttl=2)
        owner = await self.session()
        job_id = await self.accepted_job(owner)
        await self.wait_for_state(job_id, owner, "completed")
        self.assertTrue(any(self.work_dir.glob("*.csv")))

        self.now += 3
        path = f"/jobs/{job_id}"
        self.assertEqual((await self.client.get(path, headers=owner)).status_code, 404)
        for resource in ("/download", "/flows", "/events"):
            self.assertEqual(
                (await self.client.get(path + resource, headers=owner)).status_code, 404
            )
        self.assertFalse(any(self.work_dir.glob("*.csv")))
        self.assertFalse(any(self.work_dir.glob("*.sqlite3")))

    async def test_worker_failure_cleans_up_without_exposing_the_private_path(self):
        self.start_manager(fail=True)
        owner = await self.session()
        job_id = await self.accepted_job(owner)
        failed = await self.wait_for_state(job_id, owner, "failed")
        self.assertTrue(failed["error"])
        self.assertNotIn(str(self.upload_path), failed["error"])
        self.assertIsNone(failed.get("result"))
        self.assertFalse(self.upload_path.exists())
        self.assertFalse(any(self.work_dir.glob("*.csv")))
        self.assertFalse(any(self.work_dir.glob("*.sqlite3")))
        self.assertEqual(
            (await self.client.get(f"/jobs/{job_id}/flows", headers=owner)).status_code,
            404,
        )
