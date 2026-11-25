import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from src.flow_contract import parse_flow_timestamps
from src.incident_store import record_feedback, store_incidents
from src.replay_store import (
    REPLAY_VERSION,
    ReplayUnavailable,
    ReplayWindowNotFound,
    read_replay,
    read_replay_window,
    store_replay,
)


class ReplayStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "evidence.sqlite3"
        timestamps = parse_flow_timestamps([
            "2025-05-01T01:05:00+01:00",
            "invalid",
            "2025-05-01T00:01:00.999999999Z",
            "2025-05-01T00:01:00.000000001Z",
            "2025-05-01T00:01:00.000000001Z",
            "2025-05-01T00:02:00Z",
        ])
        self.metadata = timestamps.to_frame("timestamp")
        self.metadata["window_start"] = timestamps.dt.floor("min")
        self.metadata.index = [2, -5, 20, 7, 8, -1]
        self.masks = [4, 1, 128, 2, 64, 0]
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("CREATE TABLE flows (flow_number INTEGER PRIMARY KEY, signals INTEGER, evidence TEXT)")
            db.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, sort_time INTEGER, evidence TEXT)")
            db.execute("CREATE INDEX event_timeline ON events(sort_time, event_id)")
            db.executemany("INSERT INTO flows VALUES (?, ?, ?)", (
                (number, mask, json.dumps({"flow_number": number}))
                for number, mask in enumerate(self.masks, 1)
            ))
            before_boundary = int(self.metadata["window_start"].iloc[2].timestamp())
            at_boundary = int(self.metadata["window_start"].iloc[5].timestamp())
            db.executemany("INSERT INTO events VALUES (?, ?, ?)", (
                (event, seconds, json.dumps({"event_id": event}))
                for event, seconds in (("target-2", before_boundary), ("source-1", before_boundary), ("source-2", at_boundary))
            ))
            store_incidents(db, [
                {"incident_id": "incident-000001", "title": "Original incident"},
                {"incident_id": "incident-000002", "title": "A different incident"},
            ], [("incident-000001", 3), ("incident-000001", 4), ("incident-000002", 6)])

    def _index(self, *, checkpoint=None):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA foreign_keys = ON")
            return store_replay(db, self.metadata, self.masks, checkpoint=checkpoint)

    def _window(self, index, *, flow_limit=100, flow_offset=0, event_limit=100, event_offset=0):
        return read_replay_window(
            self.path, index, flow_limit=flow_limit, flow_offset=flow_offset,
            event_limit=event_limit, event_offset=event_offset, incident_limit=100, incident_offset=0,
        )

    def test_overview_counts_only_timed_flows_and_bounded_occupied_windows(self):
        summary = self._index()
        self.assertEqual(summary, {
            "schema_version": 1,
            "version": REPLAY_VERSION,
            "total_windows": 3,
            "timed_flows": 5,
            "untimed_flows": 1,
            "first_window_start": "2025-05-01T00:01:00+00:00",
            "last_window_start": "2025-05-01T00:05:00+00:00",
        })
        report = read_replay(self.path, buckets=2)
        self.assertEqual({key: report[key] for key in summary}, summary)
        self.assertEqual(report["overview"], [
            {"first_index": 0, "last_index": 1, "start": "2025-05-01T00:01:00+00:00",
             "end": "2025-05-01T00:03:00+00:00", "flow_count": 4, "flagged_flow_count": 1},
            {"first_index": 2, "last_index": 2, "start": "2025-05-01T00:05:00+00:00",
             "end": "2025-05-01T00:06:00+00:00", "flow_count": 1, "flagged_flow_count": 1},
        ])

    def test_window_synchronizes_evidence_and_preserves_timestamp_ties(self):
        self._index()
        page = self._window(0, flow_limit=2, flow_offset=1, event_limit=1, event_offset=1)
        self.assertEqual(page["window"], {
            "index": 0, "start": "2025-05-01T00:01:00+00:00", "end": "2025-05-01T00:02:00+00:00",
            "flow_count": 3, "flagged_flow_count": 1, "event_count": 2, "incident_count": 1,
        })
        self.assertEqual(page["flows"], {"rows": [{"flow_number": 5}, {"flow_number": 3}],
                                        "total": 3, "limit": 2, "offset": 1})
        self.assertEqual(page["events"], {"events": [{"event_id": "target-2"}],
                                         "total": 2, "limit": 1, "offset": 1})
        self.assertEqual(page["incidents"]["incidents"], [
            {"incident_id": "incident-000001", "title": "Original incident"},
        ])
        boundary = self._window(1)
        self.assertEqual(boundary["flows"]["rows"], [{"flow_number": 6}])
        self.assertEqual(boundary["events"]["events"], [{"event_id": "source-2"}])
        self.assertEqual(boundary["incidents"]["incidents"][0]["incident_id"], "incident-000002")
        self.assertEqual(self._window(2)["window"]["incident_count"], 0)

    def test_review_feedback_and_seeking_do_not_change_a_window(self):
        self._index()
        original = self._window(0)
        self._window(2)
        record_feedback(self.path, "incident-000001", disposition="confirmed", note="Reviewed", submission_id="review-1")
        self.assertEqual(self._window(0), original)

    def test_legacy_capture_and_absent_window_have_distinct_errors(self):
        with self.assertRaises(ReplayUnavailable):
            read_replay(self.path)
        with self.assertRaises(ReplayUnavailable):
            self._window(0)
        self._index()
        with self.assertRaises(ReplayWindowNotFound):
            self._window(3)

    def test_all_untimed_capture_has_an_empty_timeline(self):
        self.metadata = self.metadata.mask(self.metadata.notna())
        summary = self._index()
        self.assertIsNone(summary["first_window_start"])
        self.assertIsNone(summary["last_window_start"])
        self.assertEqual(summary["timed_flows"], 0)
        self.assertEqual(summary["untimed_flows"], 6)
        self.assertEqual(read_replay(self.path)["overview"], [])
        with self.assertRaises(ReplayWindowNotFound):
            self._window(0)

    def test_cancellation_rolls_back_index_writes(self):
        stages = []

        def checkpoint(stage):
            stages.append(stage)
            if len(stages) == 3:
                raise RuntimeError("canceled")

        with patch("src.replay_store._BATCH_SIZE", 1), self.assertRaisesRegex(RuntimeError, "canceled"):
            self._index(checkpoint=checkpoint)
        self.assertEqual(stages, ["indexing_replay"] * 3)
        with self.assertRaises(ReplayUnavailable):
            read_replay(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM flows").fetchone()[0], 6)
