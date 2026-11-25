from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient

import api


class DeploymentTests(IsolatedAsyncioTestCase):
    async def test_liveness_stays_available_while_readiness_reports_missing_dependencies(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            with (
                patch.object(api, "RESULTS_DIR", path / "missing-results"),
                patch.object(api, "FRONTEND_DIR", path / "missing-frontend"),
                patch.object(api, "detector", None),
                patch.object(api, "detector_error", "Unpublished model path"),
            ):
                async with AsyncClient(transport=ASGITransport(app=api.app), base_url="http://test") as client:
                    live = await client.get("/livez")
                    ready = await client.get("/readyz")
                    metrics = await client.get("/metrics")

        self.assertEqual(live.status_code, 200)
        self.assertEqual(ready.status_code, 503)
        self.assertEqual(ready.json()["checks"], {
            "detector": False, "analysis_worker": True, "results_storage": False, "frontend": False,
        })
        self.assertEqual(metrics.status_code, 200)
        self.assertIn("netra_detector_ready 0", metrics.text)
        self.assertNotIn("Unpublished model path", ready.text + metrics.text)
        for response in (live, ready, metrics):
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertIn("X-Request-ID", response.headers)

    async def test_unhandled_failure_returns_a_correlated_generic_response(self):
        transport = ASGITransport(app=api.app, raise_app_exceptions=False)
        with patch.object(api, "_detector_snapshot", side_effect=RuntimeError("private detail")):
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                with self.assertLogs("uvicorn.error.netra.requests", level="INFO") as logs:
                    response = await client.get("/readyz")

        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"detail": "An internal server error occurred."})
        self.assertIn(response.headers["X-Request-ID"], logs.output[0])
        self.assertNotIn("private detail", logs.output[0])
