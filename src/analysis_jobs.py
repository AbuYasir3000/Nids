"""Bounded, owner-scoped execution for locally submitted capture analyses."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hmac
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
from threading import Event, RLock, Thread
import time
from typing import Callable
from uuid import uuid4

if os.name == "posix":
    import fcntl


LOGGER = logging.getLogger(__name__)
TERMINAL = {"completed", "failed", "canceled"}
RESULT_SUFFIXES = {".csv", ".sqlite3"}
_WORKER_PREFIX = "worker-"
_WORKER_DIRECTORY = re.compile(r"worker-([0-9]+)-(locked\.)?[a-zA-Z0-9_-]+")
_STAGING_PREFIX = ".worker-starting-"


class JobError(Exception):
    """An expected job request or processing error safe to return to the client."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class _Canceled(Exception):
    pass


@dataclass
class _Job:
    id: str
    owner: str
    filename: str
    directory: Path
    created_at: float
    updated_at: float
    state: str = "uploading"
    stage: str = "uploading"
    result: dict | None = None
    error: str | None = None
    expires_at: float | None = None
    upload_complete: bool = False
    canceled: Event = field(default_factory=Event)
    readers: int = 0
    feed_snapshots: set[str] = field(default_factory=set)
    feed_digest: str | None = None
    submission_id: str | None = None
    submission_source: str | None = None

    @property
    def upload_path(self):
        return self.directory / "upload"


def _iso(timestamp):
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def _scavenge_dead_workers(root):
    """Remove private artifacts left by interrupted POSIX worker processes."""
    if os.name != "posix":
        return
    for child in root.iterdir():
        match = _WORKER_DIRECTORY.fullmatch(child.name)
        if match is None or child.is_symlink() or not child.is_dir():
            continue
        pid = int(match[1])
        if pid <= 0:
            continue
        if match[2]:
            try:
                lock_fd = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                continue
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                pass
            else:
                shutil.rmtree(child, ignore_errors=True)
            finally:
                os.close(lock_fd)
            continue

        # Older spools only had a PID marker.
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            shutil.rmtree(child, ignore_errors=True)
        except (PermissionError, OverflowError):
            continue


def _create_worker_spool(root):
    prefix = f"{_WORKER_PREFIX}{os.getpid()}-"
    if os.name != "posix":
        return Path(tempfile.mkdtemp(prefix=prefix, dir=root)), None

    # Publish the spool only once it is locked, so a concurrent startup cannot remove it.
    staging = Path(tempfile.mkdtemp(prefix=_STAGING_PREFIX, dir=root))
    directory = staging.with_name(f"{prefix}locked.{staging.name.removeprefix(_STAGING_PREFIX)}")
    lock_fd = None
    try:
        lock_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        staging.rename(directory)
    except BaseException:
        if lock_fd is not None:
            os.close(lock_fd)
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return directory, lock_fd


class AnalysisJobManager:
    """Own the queue, private spool, and result lifecycle of one API process."""

    def __init__(
        self,
        root: Path,
        processor: Callable,
        *,
        max_workers: int = 1,
        max_pending: int = 4,
        max_per_owner: int = 2,
        max_records: int = 12,
        max_upload_bytes: int = 128 * 1024 * 1024,
        max_result_bytes: int = 256 * 1024 * 1024,
        result_ttl: float = 3600,
        sweep_interval: float = 15,
        clock: Callable[[], float] = time.time,
    ):
        if min(
            max_workers, max_per_owner, max_records, max_upload_bytes, max_result_bytes,
            result_ttl, sweep_interval,
        ) <= 0:
            raise ValueError("Job limits and cleanup intervals must be positive.")
        if max_pending < 0:
            raise ValueError("Pending job capacity cannot be negative.")
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        _scavenge_dead_workers(root)
        self._directory, self._directory_fd = _create_worker_spool(root)
        self._processor = processor
        self._max_workers = max_workers
        self._capacity = max_workers + max_pending
        self._max_per_owner = max_per_owner
        self._max_records = max_records
        self.max_upload_bytes = max_upload_bytes
        self._max_result_bytes = max_result_bytes
        self._result_ttl = result_ttl
        self._clock = clock
        self._secret = secrets.token_bytes(32)
        self._lock = RLock()
        self._jobs: dict[str, _Job] = {}
        self._pending: dict[str, _Job] = {}
        self._running = 0
        self._outcomes = Counter()
        self._duration_seconds_count = 0
        self._duration_seconds_sum = 0.0
        self._closed = False
        self._stop_sweeper = Event()
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="capture-analysis")
        self._sweeper = Thread(target=self._sweep_loop, args=(sweep_interval,), daemon=True)
        self._sweeper.start()

    def _sign(self, nonce: str) -> str:
        return hmac.digest(self._secret, nonce.encode("ascii"), "sha256").hex()

    def issue_session(self) -> str:
        with self._lock:
            if self._closed:
                raise JobError(503, "Analysis jobs are currently unavailable.")
            nonce = secrets.token_urlsafe(24)
            return f"{nonce}.{self._sign(nonce)}"

    def _owner(self, token: str) -> str:
        if isinstance(token, str) and len(token) == 97:
            nonce, separator, signature = token.partition(".")
            if separator and re.fullmatch(r"[a-zA-Z0-9_-]{32}", nonce):
                if re.fullmatch(r"[0-9a-f]{64}", signature) and hmac.compare_digest(signature, self._sign(nonce)):
                    return nonce
        raise JobError(401, "A valid analysis session is required.")

    def _set_state(self, job, state, stage=None):
        if state in TERMINAL and job.state not in TERMINAL:
            self._outcomes[state] += 1
        job.state = state
        job.stage = stage if stage is not None else state
        job.updated_at = self._clock()
        if state in TERMINAL:
            job.expires_at = job.updated_at + self._result_ttl

    def observability_snapshot(self):
        """Return process-local queue state and cumulative outcomes without identifiers."""
        with self._lock:
            states = Counter(job.state for job in self._jobs.values() if job.state not in TERMINAL)
            return {
                "available": not self._closed,
                "accepting_jobs": (
                    not self._closed
                    and states.total() < self._capacity
                    and len(self._jobs) < self._max_records
                ),
                "capacity": self._capacity,
                **{state: states[state] for state in ("uploading", "queued", "running", "canceling")},
                **{f"{state}_total": self._outcomes[state] for state in sorted(TERMINAL)},
                "duration_seconds_count": self._duration_seconds_count,
                "duration_seconds_sum": self._duration_seconds_sum,
            }

    def _snapshot(self, job):
        status = {
            "id": job.id,
            "filename": job.filename,
            "state": job.state,
            "stage": job.stage,
            "created_at": _iso(job.created_at),
            "updated_at": _iso(job.updated_at),
            "expires_at": _iso(job.expires_at),
        }
        if job.result is not None:
            status["result"] = job.result
        if job.error is not None:
            status["error"] = job.error
        if job.submission_id is not None:
            status["upload_committed"] = job.upload_complete
        return status

    def _reap(self):
        now = self._clock()
        for job in list(self._jobs.values()):
            if job.expires_at is not None and job.expires_at <= now and not job.readers:
                if self._remove_directory(job):
                    del self._jobs[job.id]

    @staticmethod
    def _remove_directory(job):
        try:
            shutil.rmtree(job.directory)
        except FileNotFoundError:
            pass
        except OSError:
            LOGGER.warning("Could not remove private analysis artifacts")
            return False
        return True

    def _sweep_loop(self, interval):
        while not self._stop_sweeper.wait(interval):
            with self._lock:
                self._reap()

    def _owned_job(self, token, job_id):
        owner = self._owner(token)
        self._reap()
        job = self._jobs.get(job_id)
        if job is None or job.owner != owner or (
            job.expires_at is not None and job.expires_at <= self._clock()
        ):
            raise JobError(404, "Analysis job not found or expired.")
        return job

    def reserve(self, token: str, filename: str) -> tuple[str, Path]:
        owner = self._owner(token)
        with self._lock:
            if self._closed:
                raise JobError(503, "Analysis jobs are currently unavailable.")
            self._reap()
            active = [job for job in self._jobs.values() if job.state not in TERMINAL]
            if len(active) >= self._capacity or len(self._jobs) >= self._max_records:
                raise JobError(429, "Analysis queue is full. Try again later.")
            if sum(job.owner == owner for job in active) >= self._max_per_owner:
                raise JobError(429, "This session has reached its active analysis limit.")
            # Reserve the slot before the caller reads any upload bytes.
            job_id = str(uuid4())
            directory = self._directory / job_id
            directory.mkdir(mode=0o700)
            now = self._clock()
            job = _Job(job_id, owner, filename, directory, now, now)
            self._jobs[job_id] = job
            return job_id, job.upload_path

    def _submission_job(self, owner, submission_id):
        now = self._clock()
        return next((
            job for job in self._jobs.values()
            if job.owner == owner and job.submission_id == submission_id
            and (job.expires_at is None or job.expires_at > now)
        ), None)

    def reserve_submission(self, token, filename, submission_id, *, source):
        """Claim one upload slot or return the previously committed job."""
        if submission_id is None:
            job_id, path = self.reserve(token, filename)
            return job_id, path, None

        owner = self._owner(token)
        with self._lock:
            self._reap()
            existing = self._submission_job(owner, submission_id)
            if existing is not None:
                if (existing.filename, existing.submission_source) != (filename, source):
                    raise JobError(409, "This submission already belongs to a different capture.")
                if not existing.upload_complete:
                    raise JobError(409, "This submission is still uploading. Check its status before retrying.")
                return None, None, self._snapshot(existing)

            job_id, path = self.reserve(token, filename)
            job = self._jobs[job_id]
            job.submission_id = submission_id
            job.submission_source = source
            return job_id, path, None

    def get_submission(self, token, submission_id):
        owner = self._owner(token)
        with self._lock:
            self._reap()
            job = self._submission_job(owner, submission_id)
            if job is None:
                raise JobError(404, "Analysis submission not found or expired.")
            return self._snapshot(job)

    def _reusable_feed_jobs(self, owner):
        return (
            job for job in self._jobs.values()
            if job.owner == owner and job.state in {"uploading", "queued", "running", "completed"}
            and (job.expires_at is None or job.expires_at > self._clock())
        )

    def reserve_feed(self, token, filename, snapshot_id):
        """Reuse a submitted snapshot or reserve a private slot for its copy."""
        owner = self._owner(token)
        with self._lock:
            if self._closed:
                raise JobError(503, "Analysis jobs are currently unavailable.")
            self._reap()
            for job in self._reusable_feed_jobs(owner):
                if snapshot_id in job.feed_snapshots:
                    return None, None, {**self._snapshot(job), "deduplicated": True}
            job_id, path = self.reserve(token, filename)
            self._jobs[job_id].feed_snapshots.add(snapshot_id)
            return job_id, path, None

    def enqueue_feed(self, token, job_id, digest):
        """Deduplicate byte-identical feed snapshots within one session."""
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "uploading" or self._closed:
                raise JobError(409, "Analysis is no longer accepting an upload.")
            for existing in self._reusable_feed_jobs(job.owner):
                if existing.id != job_id and existing.feed_digest == digest:
                    existing.feed_snapshots.update(job.feed_snapshots)
                    self.abort_upload(token, job_id)
                    return {**self._snapshot(existing), "deduplicated": True}
            result = self.enqueue(token, job_id)
            job.feed_digest = digest
            return {**result, "deduplicated": False}

    def check_upload(self, token: str, job_id: str) -> None:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "uploading":
                raise JobError(409, "Analysis is no longer accepting an upload.")

    def enqueue(self, token: str, job_id: str) -> dict:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "uploading" or self._closed:
                raise JobError(409, "Analysis is no longer accepting an upload.")
            if not job.upload_path.is_file() or job.upload_path.stat().st_size == 0:
                raise JobError(400, "Capture is empty.")
            if job.upload_path.stat().st_size > self.max_upload_bytes:
                raise JobError(413, "Capture exceeds the upload limit.")
            job.upload_complete = True
            self._set_state(job, "queued")
            self._pending[job.id] = job
            self._schedule()
            return self._snapshot(job)

    def _schedule(self):
        while not self._closed and self._pending and self._running < self._max_workers:
            job = self._pending.pop(next(iter(self._pending)))
            self._running += 1
            self._executor.submit(self._work, job)

    def abort_upload(self, token: str, job_id: str) -> None:
        owner = self._owner(token)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != owner:
                return
            if job.state == "uploading" or (job.state == "canceling" and not job.upload_complete):
                job.submission_id = None
                canceled = job.canceled.is_set()
                removed = self._remove_directory(job)
                if canceled or not removed:
                    self._set_state(job, "canceled")
                else:
                    del self._jobs[job_id]

    def _work(self, job):
        start = time.perf_counter()

        def checkpoint(stage):
            with self._lock:
                if job.canceled.is_set() or self._closed:
                    raise _Canceled()
                self._set_state(job, "running", stage)

        result = None
        error = None
        try:
            checkpoint("starting")
            result = self._processor(job.upload_path, job.filename, job.id, job.directory, checkpoint)
            if not isinstance(result, dict):
                raise TypeError("A completed analysis must return a results object.")
            files = [job.directory / f"{job.id}{suffix}" for suffix in RESULT_SUFFIXES]
            size = sum(path.stat().st_size for path in files)
            if size > self._max_result_bytes:
                raise JobError(413, "The generated evidence exceeds the job result size limit.")
        except _Canceled:
            job.canceled.set()
        except JobError as exc:
            error = exc.detail
        except Exception:
            LOGGER.error("Unexpected error during capture analysis")
            error = "Capture analysis failed."

        with self._lock:
            try:
                job.upload_path.unlink(missing_ok=True)
            except OSError:
                LOGGER.warning("Could not remove private capture upload")
                error = "Could not finish storing the capture results."
            if job.canceled.is_set() or self._closed:
                self._remove_directory(job)
                self._set_state(job, "canceled")
            elif error is not None:
                self._remove_directory(job)
                job.error = error
                self._set_state(job, "failed")
            else:
                job.result = result
                self._set_state(job, "completed")
            self._duration_seconds_count += 1
            self._duration_seconds_sum += time.perf_counter() - start
            self._running -= 1
            self._schedule()

    def get(self, token: str, job_id: str) -> dict:
        with self._lock:
            return self._snapshot(self._owned_job(token, job_id))

    def cancel(self, token: str, job_id: str) -> dict:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state not in TERMINAL:
                job.canceled.set()
                if self._pending.pop(job.id, None) is not None:
                    self._remove_directory(job)
                    self._set_state(job, "canceled")
                else:
                    self._set_state(job, "canceling")
            return self._snapshot(job)

    def _result_path(self, job, suffix):
        if suffix not in RESULT_SUFFIXES or job.state != "completed":
            raise JobError(404, "Analysis result is unavailable.")
        path = job.directory / f"{job.id}{suffix}"
        if not path.is_file():
            raise JobError(404, "Analysis result is unavailable.")
        return path

    def result_path(self, token: str, job_id: str, suffix: str) -> Path:
        with self._lock:
            return self._result_path(self._owned_job(token, job_id), suffix)

    @contextmanager
    def result_file(self, token: str, job_id: str, suffix: str):
        with self._lock:
            job = self._owned_job(token, job_id)
            path = self._result_path(job, suffix)
            job.readers += 1
        try:
            yield path
        finally:
            with self._lock:
                job.readers -= 1
                self._reap()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_sweeper.set()
            for job in self._jobs.values():
                job.canceled.set()
            self._pending.clear()
        self._executor.shutdown(wait=True, cancel_futures=True)
        self._sweeper.join()
        with self._lock:
            shutil.rmtree(self._directory, ignore_errors=True)
            if self._directory_fd is not None:
                os.close(self._directory_fd)
            self._jobs.clear()
