"""Persist incident evidence and review history with an analysis."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path


_INSERT_BATCH_SIZE = 2048
_REVIEW_FIELDS = ("submission_id", "disposition", "note", "created_at", "sequence")
_INCIDENT_SELECT = """
    SELECT i.summary, r.submission_id, r.disposition, r.note, r.created_at, r.sequence
    FROM incidents AS i
    LEFT JOIN incident_feedback AS r ON r.sequence = (
        SELECT sequence FROM incident_feedback
        WHERE incident_id = i.incident_id
        ORDER BY sequence DESC LIMIT 1
    )
"""


class IncidentNotFound(LookupError):
    """The incident cannot be found in the requested analysis."""


class FeedbackConflict(ValueError):
    """A submission ID was reused with different feedback."""


def _insert_batches(db, query, rows, checkpoint):
    rows = iter(rows)
    while batch := list(islice(rows, _INSERT_BATCH_SIZE)):
        if checkpoint is not None:
            checkpoint("correlating_incidents")
        db.executemany(query, batch)


def store_incidents(db, incidents, memberships, *, checkpoint=None):
    """Add incident records to the caller's evidence transaction."""
    if not db.in_transaction:
        db.execute("BEGIN")
    db.execute("""
        CREATE TABLE incidents (
            sequence INTEGER PRIMARY KEY,
            incident_id TEXT NOT NULL UNIQUE,
            summary TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE incident_flows (
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
            flow_number INTEGER PRIMARY KEY REFERENCES flows(flow_number)
        )
    """)
    db.execute("CREATE INDEX incident_flow_lookup ON incident_flows(incident_id, flow_number)")
    db.execute("""
        CREATE TABLE incident_feedback (
            sequence INTEGER PRIMARY KEY,
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
            submission_id TEXT NOT NULL,
            disposition TEXT NOT NULL CHECK (disposition IN ('confirmed', 'false_positive', 'needs_review')),
            note TEXT NOT NULL CHECK (length(note) <= 1000),
            created_at TEXT NOT NULL,
            UNIQUE (incident_id, submission_id)
        )
    """)
    db.execute("CREATE INDEX incident_feedback_history ON incident_feedback(incident_id, sequence DESC)")

    incident_rows = (
        (incident["incident_id"], json.dumps(incident, ensure_ascii=False, allow_nan=False))
        for incident in incidents
    )
    _insert_batches(db, "INSERT INTO incidents (incident_id, summary) VALUES (?, ?)", incident_rows, checkpoint)
    _insert_batches(db, "INSERT INTO incident_flows (incident_id, flow_number) VALUES (?, ?)", memberships, checkpoint)


def _open_database(path, *, mode):
    path = Path(path).resolve()
    try:
        return sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)
    except sqlite3.OperationalError as exc:
        if not path.is_file():
            raise IncidentNotFound("Analysis evidence is unavailable.") from exc
        raise


def _has_incident_tables(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'incidents'").fetchone() is not None


def _decode_review(values):
    return dict(zip(_REVIEW_FIELDS, values, strict=True))


def _decode_incident(row):
    summary, *review = row
    latest = _decode_review(review) if review[0] is not None else None
    return {
        **json.loads(summary),
        "review_status": latest["disposition"] if latest is not None else "unreviewed",
        "latest_review": latest,
    }


def query_incidents(path, *, limit, offset):
    """List incidents in correlation order with their current review status."""
    with closing(_open_database(path, mode="ro")) as db:
        if not _has_incident_tables(db):
            return {"incidents": [], "total": 0, "limit": limit, "offset": offset}
        total = db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        page = db.execute(f"{_INCIDENT_SELECT} ORDER BY i.sequence LIMIT ? OFFSET ?", (limit, offset))
        return {
            "incidents": [_decode_incident(row) for row in page],
            "total": total,
            "limit": limit,
            "offset": offset,
        }


def read_incident(path, incident_id, *, review_limit=20, review_offset=0):
    """Return an incident and one newest-first page of its review history."""
    with closing(_open_database(path, mode="ro")) as db, db:
        db.execute("BEGIN")
        if not _has_incident_tables(db):
            raise IncidentNotFound("Incident not found in this analysis.")
        row = db.execute(f"{_INCIDENT_SELECT} WHERE i.incident_id = ?", (incident_id,)).fetchone()
        if row is None:
            raise IncidentNotFound("Incident not found in this analysis.")
        review_total = db.execute(
            "SELECT COUNT(*) FROM incident_feedback WHERE incident_id = ?", (incident_id,)
        ).fetchone()[0]
        reviews = db.execute("""
            SELECT submission_id, disposition, note, created_at, sequence
            FROM incident_feedback WHERE incident_id = ? ORDER BY sequence DESC LIMIT ? OFFSET ?
        """, (incident_id, review_limit, review_offset))
        return {
            **_decode_incident(row),
            "reviews": [_decode_review(review) for review in reviews],
            "review_total": review_total,
            "review_limit": review_limit,
            "review_offset": review_offset,
        }


def record_feedback(path, incident_id, *, disposition, note, submission_id):
    """Append a review or return the existing review for an exact retry."""
    note = "" if note is None else note
    with closing(_open_database(path, mode="rw")) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE")
        if not _has_incident_tables(db) or db.execute(
            "SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone() is None:
            raise IncidentNotFound("Incident not found in this analysis.")

        db.execute("""
            INSERT INTO incident_feedback (incident_id, submission_id, disposition, note, created_at)
            VALUES (?, ?, ?, ?, ?) ON CONFLICT(incident_id, submission_id) DO NOTHING
        """, (incident_id, submission_id, disposition, note, datetime.now(timezone.utc).isoformat()))
        row = db.execute("""
            SELECT submission_id, disposition, note, created_at, sequence
            FROM incident_feedback WHERE incident_id = ? AND submission_id = ?
        """, (incident_id, submission_id)).fetchone()
        review = _decode_review(row)
        if review["disposition"] != disposition or review["note"] != note:
            raise FeedbackConflict("That submission ID is already linked to different feedback.")
        return review
