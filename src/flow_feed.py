"""Read finalized CSV snapshots from an operator-configured local feed."""

import errno
import hashlib
import heapq
import json
import os
import re
import stat
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


_CHUNK_SIZE = 1024 * 1024
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{64}")
_CHANGED_ERRORS = {
    errno.ENOENT, errno.ENOTDIR, errno.EISDIR,
    getattr(errno, "ELOOP", errno.ENOENT), getattr(errno, "ESTALE", errno.ENOENT),
}
_SECURE_READ_SUPPORTED = (
    hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd and os.scandir in os.supports_fd
    and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks
)


class FlowFeedError(Exception):
    """A feed failure safe to return to an authorized client."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class FlowSnapshot:
    id: str
    name: str
    size: int
    modified_at: str
    _directory: tuple[int, int]
    _file: tuple[int, int, int, int, int]

    def public(self) -> dict:
        return {"id": self.id, "name": self.name, "size": self.size, "modified_at": self.modified_at}


def _directory_identity(entry):
    return entry.st_dev, entry.st_ino


def _file_identity(entry):
    return entry.st_dev, entry.st_ino, entry.st_ctime_ns, entry.st_mtime_ns, entry.st_size


@contextmanager
def _open_directory(root):
    if not _SECURE_READ_SUPPORTED:
        raise FlowFeedError(503, "Read-only flow feeds are unavailable on this platform.")
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise FlowFeedError(503, "The configured flow feed directory could not be opened.") from exc
    try:
        yield fd
    finally:
        os.close(fd)


def _is_snapshot_name(name):
    return (
        4 < len(name) <= 255 and name.isprintable() and not name.startswith(".")
        and "/" not in name and "\\" not in name and name.lower().endswith(".csv")
    )


def _snapshots(directory):
    try:
        directory_identity = _directory_identity(os.fstat(directory))
        with os.scandir(directory) as entries:
            for entry in entries:
                if not _is_snapshot_name(entry.name):
                    continue
                try:
                    details = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(details.st_mode):
                    continue
                identity = _file_identity(details)
                key = json.dumps((directory_identity, entry.name, identity), separators=(",", ":"))
                yield FlowSnapshot(
                    id=hashlib.sha256(key.encode("ascii")).hexdigest(),
                    name=entry.name, size=details.st_size,
                    modified_at=datetime.fromtimestamp(details.st_mtime, timezone.utc).isoformat(),
                    _directory=directory_identity, _file=identity,
                )
    except OSError as exc:
        raise FlowFeedError(503, "The configured flow feed directory could not be read.") from exc


def list_flow_snapshots(root, *, max_bytes, limit=50) -> list[dict]:
    """List recent, nonempty CSVs within the analysis upload limit."""
    with _open_directory(root) as directory:
        available = (item for item in _snapshots(directory) if 0 < item.size <= max_bytes)
        newest = heapq.nlargest(limit, available, key=lambda item: (item._file[3], item.name))
        return [item.public() for item in newest]


def _check_size(size, max_bytes):
    if size > max_bytes:
        raise FlowFeedError(413, "Flow snapshot exceeds the analysis upload limit.")
    if size <= 0:
        raise FlowFeedError(400, "Flow snapshot is empty.")


def get_flow_snapshot(root, snapshot_id, *, max_bytes) -> FlowSnapshot:
    """Resolve an opaque snapshot ID within the configured feed directory."""
    if isinstance(snapshot_id, str) and _SNAPSHOT_ID.fullmatch(snapshot_id):
        with _open_directory(root) as directory, closing(_snapshots(directory)) as snapshots:
            for snapshot in snapshots:
                if snapshot.id == snapshot_id:
                    _check_size(snapshot.size, max_bytes)
                    return snapshot
    raise FlowFeedError(404, "Flow snapshot is unavailable. Refresh the feed and try again.")


def _changed_snapshot():
    return FlowFeedError(409, "Flow snapshot changed during import. Refresh the feed and try again.")


def _check_file(entry, snapshot):
    if not stat.S_ISREG(entry.st_mode) or _file_identity(entry) != snapshot._file:
        raise _changed_snapshot()


def copy_flow_snapshot(root, snapshot, destination, *, max_bytes, checkpoint=None) -> str:
    """Stage one unchanged snapshot in the private job directory and hash its bytes."""
    _check_size(snapshot.size, max_bytes)
    if not _is_snapshot_name(snapshot.name):
        raise _changed_snapshot()

    destination = Path(destination)
    digest = hashlib.sha256()
    size = 0
    created = complete = False
    try:
        with _open_directory(root) as directory:
            if _directory_identity(os.fstat(directory)) != snapshot._directory:
                raise _changed_snapshot()
            _check_file(os.stat(snapshot.name, dir_fd=directory, follow_symlinks=False), snapshot)
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(snapshot.name, flags, dir_fd=directory), "rb", buffering=0) as source:
                _check_file(os.fstat(source.fileno()), snapshot)
                try:
                    output = destination.open("xb")
                except OSError as exc:
                    raise FlowFeedError(503, "The private analysis spool could not be opened.") from exc
                with output as staged:
                    created = True
                    while True:
                        if checkpoint is not None:
                            checkpoint()
                        block = source.read(min(_CHUNK_SIZE, max_bytes - size + 1))
                        if not block:
                            break
                        size += len(block)
                        _check_size(size, max_bytes)
                        if size > snapshot.size:
                            raise _changed_snapshot()
                        staged.write(block)
                        digest.update(block)
                if size != snapshot.size:
                    raise _changed_snapshot()
                _check_file(os.fstat(source.fileno()), snapshot)
                _check_file(os.stat(snapshot.name, dir_fd=directory, follow_symlinks=False), snapshot)
                root_entry = os.stat(root, follow_symlinks=False)
                if not stat.S_ISDIR(root_entry.st_mode) or _directory_identity(root_entry) != snapshot._directory:
                    raise _changed_snapshot()
        complete = True
        return digest.hexdigest()
    except OSError as exc:
        if exc.errno in _CHANGED_ERRORS:
            raise _changed_snapshot() from exc
        raise FlowFeedError(503, "The flow snapshot could not be staged for analysis.") from exc
    finally:
        if created and not complete:
            with suppress(OSError):
                destination.unlink()
