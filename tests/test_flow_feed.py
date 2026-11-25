import hashlib
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from src.flow_feed import FlowFeedError, copy_flow_snapshot, get_flow_snapshot, list_flow_snapshots


@unittest.skipUnless(os.name == "posix", "secure directory-relative reads require POSIX file descriptors")
class FlowFeedTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.root = self.base / "feed"
        self.root.mkdir()
        self.destination = self.base / "upload"

    def _file(self, name, payload=b"feature,label\n1,BENIGN\n"):
        source = self.root / name
        source.write_bytes(payload)
        return source

    def _snapshot(self, name, *, max_bytes=1024):
        entries = list_flow_snapshots(self.root, max_bytes=max_bytes)
        snapshot_id = next(entry["id"] for entry in entries if entry["name"] == name)
        return get_flow_snapshot(self.root, snapshot_id, max_bytes=max_bytes)

    def test_list_only_recent_finalized_regular_files_under_limit(self):
        old = self._file("old.csv")
        newest = self._file("Latest.CSV")
        os.utime(old, (100, 100))
        os.utime(newest, (200, 200))
        self._file(".partial.csv")
        self._file("partial.csv.tmp")
        self._file("oversized.csv", b"x" * 1025)
        self._file("empty.csv", b"")
        (self.root / "directory.csv").mkdir()
        (self.root / "symlink.csv").symlink_to(newest)
        os.mkfifo(self.root / "pipe.csv")

        listing = list_flow_snapshots(self.root, max_bytes=1024)
        self.assertEqual([item["name"] for item in listing], ["Latest.CSV", "old.csv"])
        self.assertEqual(list_flow_snapshots(self.root, max_bytes=1024, limit=1), listing[:1])
        self.assertEqual(listing[0]["modified_at"], datetime.fromtimestamp(200, timezone.utc).isoformat())
        self.assertEqual(set(listing[0]), {"id", "name", "size", "modified_at"})

    def test_invalid_unknown_and_removed_ids_are_unavailable(self):
        source = self._file("one.csv")
        snapshot = self._snapshot(source.name)
        source.rename(self.root / "removed.csv.old")
        for snapshot_id in ("one.csv", "../one.csv", "a" * 64, snapshot.id, None):
            with self.subTest(snapshot_id=snapshot_id), self.assertRaises(FlowFeedError) as raised:
                get_flow_snapshot(self.root, snapshot_id, max_bytes=1024)
            self.assertEqual(raised.exception.status_code, 404)

    def test_source_is_unchanged_and_identical_content_hashes_match(self):
        contents = b"feature,label\n1,BENIGN\n"
        first = self._file("first.csv", contents)
        second = self._file("second.csv", contents)
        snapshots = [self._snapshot(path.name) for path in (first, second)]
        self.assertNotEqual(snapshots[0].id, snapshots[1].id)
        expected = hashlib.sha256(contents).hexdigest()
        for source, snapshot in zip((first, second), snapshots):
            output = self.base / (source.name + ".job")
            before = source.stat()
            digest = copy_flow_snapshot(self.root, snapshot, output, max_bytes=1024)
            self.assertEqual(digest, expected)
            self.assertEqual(output.read_bytes(), contents)
            after = source.stat()
            self.assertEqual((after.st_mtime_ns, after.st_ctime_ns, after.st_size),
                             (before.st_mtime_ns, before.st_ctime_ns, before.st_size))

    def test_replacement_after_open_discards_the_staged_copy(self):
        source = self._file("original.csv")
        snapshot = self._snapshot(source.name)
        external = self.base / "unapproved.csv"
        external.write_text("outside the feed", encoding="utf-8")

        def replace_source():
            if not source.is_symlink():
                source.rename(self.root / "original.csv.old")
                source.symlink_to(external)

        with self.assertRaises(FlowFeedError) as raised:
            copy_flow_snapshot(self.root, snapshot, self.destination, max_bytes=1024, checkpoint=replace_source)
        self.assertEqual(raised.exception.status_code, 409)
        self.assertFalse(self.destination.exists())
        self.assertEqual(external.read_text(encoding="utf-8"), "outside the feed")

    def test_same_size_edit_with_restored_mtime_is_detected(self):
        source = self._file("snapshot.csv", b"1234")
        snapshot = self._snapshot(source.name)
        metadata = source.stat()
        edited = False

        def rewrite_source():
            nonlocal edited
            if not edited:
                source.write_bytes(b"5678")
                os.utime(source, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
                edited = True

        with self.assertRaises(FlowFeedError) as raised:
            copy_flow_snapshot(self.root, snapshot, self.destination, max_bytes=1024, checkpoint=rewrite_source)
        self.assertEqual(raised.exception.status_code, 409)
        self.assertFalse(self.destination.exists())

    def test_size_is_checked_on_resolve_and_during_copy(self):
        source = self._file("one.csv", b"1234")
        snapshot = self._snapshot(source.name)
        with self.assertRaises(FlowFeedError) as raised:
            get_flow_snapshot(self.root, snapshot.id, max_bytes=3)
        self.assertEqual(raised.exception.status_code, 413)

        def grow_source():
            if source.stat().st_size == 4:
                with source.open("ab") as stream:
                    stream.write(b"1234")

        with self.assertRaises(FlowFeedError) as raised:
            copy_flow_snapshot(self.root, snapshot, self.destination, max_bytes=6, checkpoint=grow_source)
        self.assertEqual(raised.exception.status_code, 413)
        self.assertFalse(self.destination.exists())

    def test_checkpoint_failure_discards_stage_and_preserves_cancellation(self):
        source = self._file("one.csv")

        def canceled():
            raise RuntimeError("analysis canceled")

        with self.assertRaisesRegex(RuntimeError, "analysis canceled"):
            copy_flow_snapshot(self.root, self._snapshot(source.name), self.destination, max_bytes=1024, checkpoint=canceled)
        self.assertFalse(self.destination.exists())
        self.assertTrue(source.is_file())

    def test_configured_directory_symlink_and_existing_spool_are_refused(self):
        source = self._file("one.csv")
        alias = self.base / "linked-feed"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(FlowFeedError) as raised:
            list_flow_snapshots(alias, max_bytes=1024)
        self.assertEqual(raised.exception.status_code, 503)

        self.destination.write_bytes(b"existing spool")
        with self.assertRaises(FlowFeedError) as raised:
            copy_flow_snapshot(self.root, self._snapshot(source.name), self.destination, max_bytes=1024)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertEqual(self.destination.read_bytes(), b"existing spool")
