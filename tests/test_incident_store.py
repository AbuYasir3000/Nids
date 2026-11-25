import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from src.incident_store import (
    FeedbackConflict,
    IncidentNotFound,
    query_incidents,
    read_incident,
    record_feedback,
    store_incidents,
)


class IncidentStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "evidence.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE flows (flow_number INTEGER PRIMARY KEY)")
            db.executemany("INSERT INTO flows VALUES (?)", [(1,), (2,), (3,)])

    def _store(self, *, checkpoint=None):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA foreign_keys = ON")
            store_incidents(
                db,
                [
                    {"incident_id": "incident-000001", "flow_count": 2, "title": "Source burst"},
                    {"incident_id": "incident-000002", "flow_count": 1, "title": "Alert"},
                ],
                iter([
                    ("incident-000001", 1),
                    ("incident-000001", 3),
                    ("incident-000002", 2),
                ]),
                checkpoint=checkpoint,
            )

    def test_paging_and_exact_flow_membership(self):
        self._store()
        page = query_incidents(self.path, limit=1, offset=1)
        self.assertEqual((page["total"], page["limit"], page["offset"]), (2, 1, 1))
        self.assertEqual(page["incidents"][0]["incident_id"], "incident-000002")
        self.assertEqual(page["incidents"][0]["review_status"], "unreviewed")
        self.assertIsNone(page["incidents"][0]["latest_review"])

        with closing(sqlite3.connect(self.path)) as db:
            flows = db.execute("""
                SELECT flow_number FROM incident_flows WHERE incident_id = ? ORDER BY flow_number
            """, ("incident-000001",)).fetchall()
        self.assertEqual(flows, [(1,), (3,)])

    def test_retry_is_idempotent_and_changed_content_conflicts(self):
        self._store()
        incident = "incident-000001"
        initial = record_feedback(
            self.path, incident, disposition="confirmed", note="Reviewed ✓", submission_id="same-id",
        )
        retried = record_feedback(
            self.path, incident, disposition="confirmed", note="Reviewed ✓", submission_id="same-id",
        )
        self.assertEqual(initial, retried)
        self.assertEqual(datetime.fromisoformat(initial["created_at"]).tzinfo, timezone.utc)
        with self.assertRaises(FeedbackConflict):
            record_feedback(
                self.path, incident, disposition="false_positive", note="Reviewed ✓", submission_id="same-id",
            )
        with self.assertRaises(FeedbackConflict):
            record_feedback(
                self.path, incident, disposition="confirmed", note="Changed", submission_id="same-id",
            )
        updated = record_feedback(
            self.path, incident, disposition="false_positive", note=None, submission_id="next-id",
        )
        self.assertEqual(updated["note"], "")
        self.assertGreater(updated["sequence"], initial["sequence"])

        detail = read_incident(self.path, incident, review_limit=1, review_offset=1)
        self.assertEqual(detail["review_status"], "false_positive")
        self.assertEqual(detail["latest_review"], updated)
        self.assertEqual(detail["review_total"], 2)
        self.assertEqual(detail["reviews"], [initial])
        page = query_incidents(self.path, limit=2, offset=0)
        self.assertEqual(page["incidents"][0]["latest_review"], updated)
        self.assertEqual(page["incidents"][1]["review_status"], "unreviewed")

    def test_simultaneous_exact_retries_share_one_review(self):
        self._store()
        incident = "incident-000001"

        def submit(_):
            return record_feedback(
                self.path, incident, disposition="needs_review", note="Evidence pending", submission_id="retry",
            )

        with ThreadPoolExecutor(max_workers=4) as executor:
            responses = list(executor.map(submit, range(8)))
        self.assertTrue(all(response == responses[0] for response in responses))
        self.assertEqual(read_incident(self.path, incident)["review_total"], 1)

    def test_old_analysis_and_missing_paths_do_not_create_storage(self):
        self.assertEqual(query_incidents(self.path, limit=20, offset=0)["total"], 0)
        with self.assertRaises(IncidentNotFound):
            read_incident(self.path, "incident-000001")
        for path in (self.path, self.path.with_name("missing.sqlite3")):
            with self.assertRaises(IncidentNotFound):
                record_feedback(path, "incident-000001", disposition="confirmed", note="", submission_id="unused")
        self.assertFalse(self.path.with_name("missing.sqlite3").exists())

    def test_checkpoint_rolls_back_schema_and_partial_records(self):
        calls = []

        def checkpoint(stage):
            calls.append(stage)
            if len(calls) == 2:
                raise RuntimeError("canceled")

        with patch("src.incident_store._INSERT_BATCH_SIZE", 1), self.assertRaisesRegex(RuntimeError, "canceled"):
            self._store(checkpoint=checkpoint)

        self.assertEqual(calls, ["correlating_incidents", "correlating_incidents"])
        with closing(sqlite3.connect(self.path)) as db:
            tables = db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        self.assertEqual(tables, [("flows",)])
